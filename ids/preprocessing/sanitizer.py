"""
Advanced Sanitizer — модуль анонімізації PII.

Детерміноване хешування (Pseudonymization) персональних даних
зі збереженням семантичного контексту для аналізу загроз.

Інтегрується в конвеєр перед відправкою даних у хмару (Gemini API),
забезпечуючи compliance з GDPR та локальним законодавством.

Архітектура:
  • Regex-based PII Detection — пошук чутливих даних за патернами
  • Deterministic Hashing (SHA-256) — однакові сутності → однакові маски
  • Local Vault — зворотний мапінг для системи реагування
  • Audit Report — звіт про кожну санітизацію для аудиту
"""

import re
import hashlib
import logging
from dataclasses import dataclass, field

logger = logging.getLogger("ids_framework.sanitizer")


@dataclass
class SanitizationReport:
    """Звіт про виконану санітизацію для аудиту та логування."""

    original_length: int = 0
    sanitized_length: int = 0
    total_masked: int = 0
    masked_by_type: dict = field(default_factory=dict)

    @property
    def pii_found(self) -> bool:
        """Чи було виявлено PII у тексті."""
        return self.total_masked > 0

    def __str__(self) -> str:
        if not self.pii_found:
            return "PII Masking: жодних PII не виявлено."
        parts = [f"PII Masking: замасковано {self.total_masked} сутностей"]
        for pii_type, count in sorted(self.masked_by_type.items()):
            parts.append(f"  • {pii_type}: {count}")
        return "\n".join(parts)


class AdvancedSanitizer:
    """
    Модуль для анонімізації PII (Персональних даних) зі збереженням семантичного контексту.

    Використовує детерміноване хешування (Pseudonymization), щоб однакові сутності
    (наприклад, однакові спам-email'и) отримували однакові маски.

    ВАЖЛИВО для IDS:
      • IP-адреси НЕ маскуються — вони є ключовими індикаторами загроз.
      • Email, кредитні картки, IBAN, паролі — маскуються.
      • URL та Телефони НЕ маскуються — щоб уникнути приховування Hex-пейлоадів (SQLi) 
        та шкідливих посилань (RCE, LFI) від LLM.
    """

    PII_PATTERNS = {
        # Зупиняємо пошук пароля на пробілах, амперсандах (URL параметри) та лапках
        "PASSWORD": (
            r"(?i)(?:password|passwd|пароль|pass)\s*[:=]\s*(?P<mask>[^\s&'\"\;]+)"
        ),
        "IBAN": (
            r"\b[A-Z]{2}\d{2}[A-Z0-9]{4}\d{7}([A-Z0-9]?){0,16}\b"
        ),
        "CREDIT_CARD": (
            r"\b(?:\d[ -]*?){13,16}\b"
        ),
        "EMAIL": (
            r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}"
        ),
        # Видалено "PHONE", оскільки він хибно маскував Hex-пейлоади (наприклад 0x7178787071)
        # Видалено "URL", оскільки він приховував шкідливі сервери зловмисників
    }

    def __init__(self, enabled: bool = True, verbose: bool = False):
        """
        Args:
            enabled: Якщо False, sanitize() повертає текст без змін (bypass).
            verbose: Якщо True, виводить звіт у консоль після кожної санітизації.
        """
        self.enabled = enabled
        self.verbose = verbose

        # Компілюємо regex заздалегідь для продуктивності
        self._compiled_patterns = {
            name: re.compile(pattern)
            for name, pattern in self.PII_PATTERNS.items()
        }

        # Локальне сховище (Vault) для зворотного мапінгу
        self.vault: dict[str, str] = {}

        # Лічильник усіх санітизацій за сесію
        self.total_sanitizations = 0
        self.total_entities_masked = 0

        # Регулярні вирази для виключень (білий список)
        self.WHITELIST_PATTERNS = [
            r"amp_preconnect_polyfill_404_or_other_error_expected\._Do_not_worry_about_it\?[^\s\"']+"
        ]

    def _hash_entity(self, entity: str, entity_type: str) -> str:
        """Створює короткий детермінований хеш для сутності."""
        entity_hash = hashlib.sha256(entity.encode()).hexdigest()[:8]
        masked_value = f"[{entity_type}_{entity_hash}]"

        # Зберігаємо в локальне сховище для можливого "розпакування" системою реагування
        self.vault[masked_value] = entity

        return masked_value

    def sanitize(self, text: str) -> tuple[str, SanitizationReport]:
        """
        Проходить по тексту і замінює всі чутливі дані на їх хешовані маски.

        Args:
            text: Вхідний текст з потенційними PII.

        Returns:
            Кортеж (замаскований_текст, звіт_санітизації).
        """
        report = SanitizationReport(original_length=len(text))

        if not self.enabled:
            report.sanitized_length = len(text)
            return text, report

        sanitized_text = text

        # 1. Тимчасово приховуємо значення з білого списку (Whitelist)
        whitelisted_items = {}
        for idx, pattern in enumerate(self.WHITELIST_PATTERNS):
            for match in re.finditer(pattern, sanitized_text):
                placeholder = f"__WHITELIST_{idx}_{match.start()}__"
                whitelisted_items[placeholder] = match.group(0)
                # Робимо заміну лише першого входження, щоб не поламати якщо є однакові
                sanitized_text = sanitized_text.replace(match.group(0), placeholder, 1)

        # 2. Основна санітизація PII
        for entity_type, compiled_re in self._compiled_patterns.items():
            matches = list(compiled_re.finditer(sanitized_text))

            # Замінюємо з кінця до початку, щоб не збити індекси
            for match in reversed(matches):
                if "mask" in match.groupdict() and match.group("mask") is not None:
                    original_value = match.group("mask")
                    start_idx, end_idx = match.span("mask")
                else:
                    original_value = match.group(0)
                    start_idx, end_idx = match.span()

                masked_value = self._hash_entity(original_value, entity_type)

                sanitized_text = (
                    sanitized_text[:start_idx] + masked_value + sanitized_text[end_idx:]
                )

                # Оновлюємо звіт
                report.total_masked += 1
                report.masked_by_type[entity_type] = (
                    report.masked_by_type.get(entity_type, 0) + 1
                )

        # 3. Повертаємо значення з білого списку на їхні місця
        for placeholder, original in whitelisted_items.items():
            sanitized_text = sanitized_text.replace(placeholder, original, 1)

        report.sanitized_length = len(sanitized_text)

        # Оновлюємо глобальні лічильники
        self.total_sanitizations += 1
        self.total_entities_masked += report.total_masked

        # Виведення звіту, якщо увімкнено verbose
        if self.verbose and report.pii_found:
            logger.info(f"🛡️ {report}")

        return sanitized_text, report

    def reverse_lookup(self, masked_value: str) -> str:
        """Повертає оригінальне значення з маски (доступно ТІЛЬКИ локальній системі реагування)."""
        return self.vault.get(masked_value, "UNKNOWN_ENTITY")

    def get_stats(self) -> dict:
        """Повертає статистику санітизацій за сесію."""
        return {
            "total_sanitizations": self.total_sanitizations,
            "total_entities_masked": self.total_entities_masked,
            "vault_size": len(self.vault),
        }


# =====================================================================
# Демонстрація роботи
# =====================================================================
if __name__ == "__main__":
    sanitizer = AdvancedSanitizer(verbose=True)

    log_sample = (
        "Користувач Admin спробував виконати ін'єкцію 0x7178787071. "
        "А інший користувач надіслав свій пароль від john.doe@corporate.com. "
        "Його IBAN UA213223130000026007233566001. "
        "Хвилинку, password=SuperSecret123&action=login знайдено в логах! "
        "Атака завантажує шелл з http://evil-login-bank.com/shell.sh"
    )

    print("--- ДО САНІТИЗАЦІЇ ---")
    print(log_sample)

    safe_log, report = sanitizer.sanitize(log_sample)

    print("\n--- ПІСЛЯ САНІТИЗАЦІЇ (Для відправки у Gemini) ---")
    print(safe_log)

    print(f"\n--- ЗВІТ ---")
    print(report)

    print("\n--- ЗВОРОТНИЙ ПОШУК (Локальне реагування) ---")
    for mask, original in sanitizer.vault.items():
        print(f"  {mask} -> {original}")

