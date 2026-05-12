"""
Key Rotator — модуль ротації API ключів.

Round-robin ротація ключів Google Gemini API з автоматичним
відновленням вичерпаних ключів о 10:00 за Київським часом.

Включає ResilientClient — обгортку над genai.Client з автоматичним
retry та ротацією ключів при 429/5xx помилках.

"""

import os
import time
import logging
import re
from collections import deque
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

from google import genai

from ids import config as cfg

logger = logging.getLogger(__name__)


class KeyExhaustedError(Exception):
    """Викидається, коли всі надані ключі вичерпали свою квоту."""

    pass


class GeminiRequestError(Exception):
    """Викидається, коли retry вичерпано без вичерпання API ключів."""

    pass


class KeyRotator:
    """
    Клас для керування ротацією API ключів за принципом round-robin
    з автоматичним відновленням ключів о 10:00 за Київським часом
    наступного дня після вичерпання квоти.

    Формат ключів у ids/config/.env:
      GOOGLE_API_KEY1="ключ1"  # коментар
      GOOGLE_API_KEY2="ключ2"  # коментар
      ... або старий формат:
      GOOGLE_API_KEYS="key1,key2,key3"
    """

    def __init__(self, keys_string: str = None):
        if keys_string:
            # Прямий список через кому (для тестів)
            all_keys = [k.strip() for k in keys_string.split(",") if k.strip()]
        else:
            all_keys = self._load_keys_from_env()

        if not all_keys:
            raise ValueError(
                "Не знайдено жодного API ключа! Перевірте змінні "
                "GOOGLE_API_KEY1, GOOGLE_API_KEY2, ... у ids/config/.env файлі."
            )

        self.active_keys = all_keys.copy()
        self.exhausted_keys = {}  # { "API_KEY": datetime_restore_time }
        self.current_index = 0

        logger.info(f"🔑 Завантажено {len(self.active_keys)} API ключів.")

    @staticmethod
    def _load_keys_from_env() -> list[str]:
        """
        Завантажує API ключі з оточення.

        Підтримує два формати:
          1. Новий: GOOGLE_API_KEY1, GOOGLE_API_KEY2, ... (кожен окремо)
          2. Старий: GOOGLE_API_KEYS="key1,key2,key3" (через кому)
        """
        # Спочатку пробуємо новий формат: GOOGLE_API_KEY{N}
        # Збираємо пари (число, значення) для правильного сортування
        numbered_keys: list[tuple[int, str]] = []
        for key_name, value in os.environ.items():
            # Шукаємо GOOGLE_API_KEY1, GOOGLE_API_KEY2, ... але НЕ GOOGLE_API_KEYS
            if (
                key_name.startswith("GOOGLE_API_KEY")
                and key_name != "GOOGLE_API_KEYS"
            ):
                suffix = key_name[len("GOOGLE_API_KEY"):]
                if suffix.isdigit():
                    clean_value = value.strip().strip('"').strip("'")
                    if clean_value:
                        numbered_keys.append((int(suffix), clean_value))

        if numbered_keys:
            # Сортуємо по числовому суфіксу: KEY1, KEY2, ..., KEY10, KEY11, ...
            numbered_keys.sort(key=lambda x: x[0])
            return [v for _, v in numbered_keys]

        # Fallback: старий формат через кому
        keys_string = os.getenv("GOOGLE_API_KEYS", "")
        if keys_string:
            return [k.strip() for k in keys_string.split(",") if k.strip()]

        return []

    @property
    def total_keys_count(self) -> int:
        """Загальна кількість ключів (активних + вичерпаних)."""
        return len(self.active_keys) + len(self.exhausted_keys)

    def available_keys(self) -> list[str]:
        """Повертає поточні активні ключі після відновлення прострочених exhausted keys."""
        self._check_and_restore_keys()
        return self.active_keys.copy()

    def _get_kyiv_now(self) -> datetime:
        """Повертає поточний час за Києвом."""
        return datetime.now(ZoneInfo("Europe/Kyiv"))

    def _check_and_restore_keys(self) -> None:
        """Перевіряє, чи настав час (10:00 наступного дня) для відновлення вичерпаних ключів."""
        now = self._get_kyiv_now()
        keys_to_restore = []

        for key, restore_time in self.exhausted_keys.items():
            if now >= restore_time:
                keys_to_restore.append(key)
                logger.info(
                    f"🔑 API ключ {key[:10]}... повернено у стрій (відновлено квоту)."
                )

        for key in keys_to_restore:
            if key not in self.active_keys:
                self.active_keys.append(key)
            del self.exhausted_keys[key]

    def get_next_key(self) -> str:
        """Повертає наступний доступний API ключ для поточного запиту (Round-robin)."""
        self._check_and_restore_keys()

        if not self.active_keys:
            raise KeyExhaustedError(
                "Всі доступні API ключі на даний момент вичерпали свої ліміти!"
            )

        if self.current_index >= len(self.active_keys):
            self.current_index = 0

        key = self.active_keys[self.current_index]
        self.current_index = (self.current_index + 1) % len(self.active_keys)

        return key

    def mark_key_exhausted(self, key: str) -> None:
        """
        Відключає ключ від автономної системи ротації до 10:00 ранку (Київський час).
        Якщо зараз до 10:00, відновлення відбудеться сьогодні.
        Якщо після 10:00, відновлення відбудеться завтра.
        Метод викликається, коли сервер повертає "Quota Exceeded" (ДЕННА квота).
        """
        if key in self.active_keys:
            removed_index = self.active_keys.index(key)
            self.active_keys.remove(key)

            kyiv_now = self._get_kyiv_now()

            # Обчислюємо час відновлення
            if kyiv_now.hour < 10:
                restore_time = kyiv_now.replace(
                    hour=10, minute=0, second=0, microsecond=0
                )
            else:
                restore_time = (kyiv_now + timedelta(days=1)).replace(
                    hour=10, minute=0, second=0, microsecond=0
                )

            self.exhausted_keys[key] = restore_time
            logger.warning(
                f"🚫 API ключ {key[:10]}... вичерпав квоту та відключений "
                f"до {restore_time.strftime('%d.%m.%Y %H:%M:%S')} (Київський час)."
            )

            if self.active_keys:
                if removed_index < self.current_index:
                    self.current_index = (self.current_index - 1) % len(
                        self.active_keys
                    )
                else:
                    self.current_index = self.current_index % len(self.active_keys)
            else:
                self.current_index = 0


# =====================================================================
# ResilientClient — централізована обробка помилок та ротація
# =====================================================================


class ResilientClient:
    """
    Обгортка над genai.Client з автоматичною ротацією ключів.

    Централізує всю логіку обробки помилок API (429, 5xx)
    та ротації ключів в одному місці.

    КЛЮЧОВА ЛОГІКА обробки 429:
    ─────────────────────────────
    Проблема: preview-модель може повертати 429 "resource exhausted"
    через ГЛОБАЛЬНИЙ ліміт моделі (не per-key). В такому випадку
    ротація ключів НЕ допоможе — всі ключі отримають те саме 429.

    Рішення:
      1. Перша 429 → ротуємо ключ (можливо, це per-key ліміт)
      2. Друга 429 поспіль → ротуємо + збільшуємо wait
      3. Третя+ 429 поспіль → СТОП ротації! Це модельний ліміт.
         Чекаємо з exponential backoff (30→60→120 сек) без ротації.
      4. Після успішного запиту → скидаємо лічильник.

    Два режими використання:
      • generate_content(**kwargs) — автоматичний retry з ротацією
      • raw_client + handle_api_error(e) — для chat sessions (Watchman)
    """

    # Скільки послідовних 429 на РІЗНИХ ключах = модельний rate limit
    MODEL_RATE_LIMIT_THRESHOLD = 3
    # Базовий час очікування при модельному rate limit (секунди)
    MODEL_RATE_LIMIT_BASE_WAIT = 30
    # Максимальний час очікування (секунди)
    MODEL_RATE_LIMIT_MAX_WAIT = 120

    # FIX #5: звужені ключові слова — виключено "exhausted" (занадто широке).
    # "exhausted" ловило connection pool exhausted, retry budget exhausted і т.п.
    _RATE_LIMIT_KEYWORDS = (
        "429",
        "rate_limit",
        "rate limit",
        "resource_exhausted",
        "quota exceeded",
        "per day",
        "billing",
    )
    _API_KEY_PATTERN = re.compile(r"AIza[0-9A-Za-z_-]{20,}")
    _DETAIL_MAX_CHARS = 1200
    _RPM_WINDOW_SEC = 60.0
    _RPM_WAIT_BUFFER_SEC = 0.1

    def __init__(self, rotator: KeyRotator):
        self.rotator = rotator
        self._client: genai.Client = None
        self._current_key: str = None

        # Лічильник transient 429 помилок. Не скидається при ротації, бо саме
        # повторення 429 на різних ключах відрізняє model-level limit від per-key.
        self._consecutive_429_count = 0

        # Лічильник послідовних 5xx / таймаут помилок (скидається при успіху)
        self._consecutive_5xx_count = 0
        self._server_error_streak = 0

        # Per-key sliding windows для локального RPM throttling.
        self._request_windows: dict[str, deque[float]] = {}

        # Остання terminal failure причина для generate_content retry exhaustion.
        self._last_terminal_error: Exception | None = None
        self.stats = {
            "total_requests": 0,
            "successful_requests": 0,
            "retries": 0,
            "retryable_errors": 0,
            "non_retryable_errors": 0,
            "rate_limit_errors": 0,
            "server_errors": 0,
            "timeout_errors": 0,
            "terminal_errors": 0,
            "retry_sleep_sec": 0.0,
            "model_latency_sec": 0.0,
            "circuit_breaker_trips": 0,
            "cache_hits": 0,
            "cache_writes": 0,
            "degraded": False,
        }

        self.rotate_key()

    @property
    def current_api_key(self) -> str:
        """Поточний активний API ключ."""
        return self._current_key

    @property
    def raw_client(self) -> genai.Client:
        """Сирий genai.Client для створення чат-сесій."""
        return self._client

    @staticmethod
    def _key_label(key: str | None) -> str:
        if not key:
            return "<none>"
        return f"{key[:10]}..."

    def _safe_detail(self, value: object, *, max_chars: int | None = None) -> str:
        """Redact API keys and cap noisy API details before logging."""
        max_chars = max_chars or self._DETAIL_MAX_CHARS
        text = str(value)

        known_keys = set(self.rotator.active_keys)
        known_keys.update(self.rotator.exhausted_keys)
        if self._current_key:
            known_keys.add(self._current_key)
        for key in known_keys:
            if key:
                text = text.replace(key, f"{self._key_label(key)}[redacted]")

        text = self._API_KEY_PATTERN.sub("AIza...[redacted]", text)
        text = " ".join(text.split())
        if len(text) > max_chars:
            text = f"{text[:max_chars]}... [truncated {len(text) - max_chars} chars]"
        return text

    def _sleep(self, seconds: float) -> None:
        if seconds <= 0:
            return
        self.stats["retry_sleep_sec"] += seconds
        time.sleep(seconds)

    def record_model_latency(self, seconds: float) -> None:
        if seconds > 0:
            self.stats["model_latency_sec"] += seconds

    def to_metrics(self) -> dict:
        snapshot = dict(self.stats)
        snapshot["retry_sleep_sec"] = round(snapshot["retry_sleep_sec"], 4)
        snapshot["model_latency_sec"] = round(snapshot["model_latency_sec"], 4)
        snapshot["active_key_count"] = len(self.rotator.available_keys())
        snapshot["total_key_count"] = self.rotator.total_keys_count
        return snapshot

    def _window_for_key(self, key: str) -> deque[float]:
        return self._request_windows.setdefault(key, deque())

    def _prune_window(self, key: str, now: float) -> None:
        window = self._window_for_key(key)
        while window and now - window[0] > self._RPM_WINDOW_SEC:
            window.popleft()

    def _has_rpm_capacity(self, key: str, rmp_limit: int, now: float) -> bool:
        self._prune_window(key, now)
        return len(self._window_for_key(key)) < rmp_limit

    def _wait_until_key_available(self, keys: list[str], now: float) -> float:
        wait_times = []
        for key in keys:
            self._prune_window(key, now)
            window = self._window_for_key(key)
            if not window:
                return 0.0
            wait_times.append(self._RPM_WINDOW_SEC - (now - window[0]) + self._RPM_WAIT_BUFFER_SEC)
        return max(0.0, min(wait_times)) if wait_times else 0.0

    def _activate_key(self, key: str, *, reason: str | None = None) -> None:
        """Активує конкретний ключ без очищення його RPM window/counters."""
        previous_key = self._current_key
        self._current_key = key
        self._client = genai.Client(
            api_key=self._current_key,
            http_options={"timeout": cfg.API_TIMEOUT},
        )

        active_keys = self.rotator.active_keys
        if key in active_keys:
            self.rotator.current_index = (active_keys.index(key) + 1) % len(active_keys)

        if previous_key != self._current_key:
            suffix = f" ({reason})" if reason else ""
            logger.info(f"🔄 Активний API ключ: {self._key_label(self._current_key)}{suffix}")

    def rotate_key(self) -> None:
        """Переключається на наступний доступний ключ (може кинути KeyExhaustedError)."""
        self._activate_key(self.rotator.get_next_key())

    def track_request(self, custom_rmp_limit: int = None) -> None:
        """
        Per-key time-window RPM tracking.

        Публічний метод — викликається як з generate_content, так і з Watchman
        напряму (через raw_client режим): self.resilient_client.track_request()

        Якщо поточний ключ заповнив 60-секундне вікно, спершу шукає інший
        активний ключ з вільним локальним RPM window. Якщо всі ключі заповнені,
        чекає один раз до найближчого вільного слоту.

        Таймстамп записується ПЕРЕД відправкою запиту — це правильно,
        бо Google рахує всі відправлені запити (включно з тими, що повернули 429).

        Args:
            custom_rmp_limit: Ліміт запитів на хвилину. None → береться з cfg.RMP_LIMIT.
                              0 або від'ємне — трекінг вимкнено.
        """
        rmp_limit = custom_rmp_limit if custom_rmp_limit is not None else getattr(cfg, "RMP_LIMIT", 0)
        if rmp_limit <= 0:
            return

        now = time.monotonic()
        active_keys = self.rotator.available_keys()
        if not active_keys:
            raise KeyExhaustedError(
                "Всі доступні API ключі на даний момент вичерпали свої ліміти!"
            )

        if self._current_key not in active_keys:
            self._activate_key(active_keys[0], reason="current key unavailable")

        if not self._has_rpm_capacity(self._current_key, rmp_limit, now):
            for candidate in active_keys:
                if candidate == self._current_key:
                    continue
                if self._has_rpm_capacity(candidate, rmp_limit, now):
                    logger.debug(
                        "Local RPM window full for key %s; switching to key %s.",
                        self._key_label(self._current_key),
                        self._key_label(candidate),
                    )
                    self._activate_key(candidate, reason="local RPM window has capacity")
                    break

        if not self._has_rpm_capacity(self._current_key, rmp_limit, now):
            wait_time = self._wait_until_key_available(active_keys, now)
            if wait_time > 0:
                logger.info(
                    "⏳ RPM ліміт (%s req/хв): усі %s активні ключі тимчасово зайняті. "
                    "Чекаю %.1fс до найближчого вільного слоту.",
                    rmp_limit,
                    len(active_keys),
                    wait_time,
                )
                self._sleep(wait_time)
                now = time.monotonic()

            for candidate in active_keys:
                if self._has_rpm_capacity(candidate, rmp_limit, now):
                    self._activate_key(candidate, reason="local RPM wait completed")
                    break

        self.stats["total_requests"] += 1
        self._window_for_key(self._current_key).append(time.monotonic())

    def mark_success(self) -> None:
        """Скидає лічильники помилок після успішного запиту."""
        if self._consecutive_429_count > 0 or self._consecutive_5xx_count > 0:
            logger.info(
                f"✅ Запит успішний після невдалих спроб "
                f"(429: {self._consecutive_429_count}, 5xx: {self._consecutive_5xx_count}). "
                f"Лічильники помилок скинуто."
            )
        self._consecutive_429_count = 0
        self._consecutive_5xx_count = 0
        self._server_error_streak = 0
        self._last_terminal_error = None
        self.stats["successful_requests"] += 1

    def _is_daily_quota_error(self, error_str: str) -> bool:
        clear_daily_markers = (
            "per day",
            "per-day",
            "daily",
            "requests per day",
            "generate_content_free_tier_requests",
        )
        if any(marker in error_str for marker in clear_daily_markers):
            return True
        return "billing" in error_str and any(
            marker in error_str for marker in ("quota", "limit", "exceeded")
        )

    def _handle_rate_limit(self, error_str: str, detail: str) -> bool:
        """
        Обробка 429 Rate Limit з розрізненням per-key та модельного ліміту.

        Логіка:
          • Денна квота → відключаємо ключ, ротуємо
          • 1-2 послідовних 429 → це може бути per-key ліміт → ротуємо ключ
          • 3+ послідовних 429 → це модельний ліміт → НЕ ротуємо, чекаємо довше

        Returns:
            True якщо retry можливий, False якщо всі ключі вичерпані.
        """
        self._consecutive_429_count += 1
        self.stats["retryable_errors"] += 1
        self.stats["rate_limit_errors"] += 1

        if self._is_daily_quota_error(error_str):
            logger.warning(
                f"🚫 Квота вичерпана (ДЕННА) для ключа {self._key_label(self._current_key)} "
                f"Відключаю та ротую.\nDetail: {detail}"
            )
            self.rotator.mark_key_exhausted(self._current_key)
            self._consecutive_429_count = 0
            try:
                self.rotate_key()
                return True
            except KeyExhaustedError:
                self._last_terminal_error = KeyExhaustedError(
                    "Всі API ключі вичерпані денними квотами."
                )
                self.stats["terminal_errors"] += 1
                self.stats["degraded"] = True
                logger.error("❌ Всі API ключі вичерпані денними квотами!")
                return False

        if self._consecutive_429_count >= self.MODEL_RATE_LIMIT_THRESHOLD:
            attempts_above = (
                self._consecutive_429_count - self.MODEL_RATE_LIMIT_THRESHOLD
            )
            wait_time = min(
                self.MODEL_RATE_LIMIT_BASE_WAIT * (2 ** attempts_above),
                self.MODEL_RATE_LIMIT_MAX_WAIT,
            )
            logger.warning(
                f"🌐 Модельний rate limit (429 #{self._consecutive_429_count} поспіль). "
                f"Ротація ключів не допоможе! Чекаю {wait_time} сек "
                f"(backoff, ключ залишається {self._key_label(self._current_key)}).\n"
                f"Detail: {detail}"
            )
            self.stats["degraded"] = True
            self._sleep(wait_time)
            return True

        wait_time = 5 * self._consecutive_429_count  # 5, 10 сек
        logger.warning(
            f"🐢 Rate Limit (429 #{self._consecutive_429_count}) "
            f"для ключа {self._key_label(self._current_key)} "
            f"Чекаю {wait_time} сек та переключаюсь на наступний ключ.\n"
            f"Detail: {detail}"
        )
        self._sleep(wait_time)

        try:
            self.rotate_key()
            return True
        except KeyExhaustedError:
            self._last_terminal_error = KeyExhaustedError(
                "Всі API ключі недоступні під час rate-limit ротації."
            )
            self.stats["terminal_errors"] += 1
            self.stats["degraded"] = True
            logger.error("❌ Всі API ключі недоступні під час rate-limit ротації!")
            return False

    def handle_api_error(self, error: Exception) -> bool:
        """
        Централізована обробка API помилок.

        Аналізує помилку та вживає відповідних заходів:
          • 429 → розрізняє per-key та модельний rate limit
          • Таймаут → чекає з backoff БЕЗ ротації (FIX #4)
          • 5xx → чекає + ротує ключ після 5 поспіль

        Args:
            error: Виключення від Gemini API.

        Returns:
            True — якщо retry можливий.
            False — якщо помилка не пов'язана з квотою/сервером,
                    або всі ключі вичерпані.
        """
        error_text = str(error)
        error_str = error_text.lower()
        error_type = type(error).__name__.lower()
        error_repr = repr(error)
        detail = self._safe_detail(error_repr)
        self._last_terminal_error = None

        # --- FIX #4: Таймаут — НЕ ротуємо ключ ---
        # Таймаут = проблема моделі або мережі, а не конкретного ключа.
        # Ротація витратить свіжий ключ, але отримає ту саму проблему.
        # Обробляємо як серверне перевантаження: чекаємо з backoff.
        if (
            any(kw in error_str for kw in ("timeout", "timed out", "deadline"))
            or "timeout" in error_type
        ):
            self._consecutive_5xx_count += 1
            self._server_error_streak += 1
            self.stats["retryable_errors"] += 1
            self.stats["timeout_errors"] += 1
            self.stats["degraded"] = True
            wait_time = min(10 * self._consecutive_5xx_count, 60)
            logger.warning(
                f"⏰ Таймаут запиту (ключ {self._key_label(self._current_key)}). "
                f"Проблема на стороні моделі/мережі — ротація не допоможе. "
                f"Чекаю {wait_time}с (спроба {self._consecutive_5xx_count}).\n"
                f"Detail: {detail}"
            )
            self._sleep(wait_time)
            return True

        # --- FIX #5: Rate Limit & Quota (429) — звужені ключові слова ---
        # Видалено "exhausted" — занадто широке, ловить нерелевантні помилки.
        if any(kw in error_str for kw in self._RATE_LIMIT_KEYWORDS):
            return self._handle_rate_limit(error_str, detail)

        # --- Сервер перевантажений (5xx) ---
        if any(
            code in error_str for code in ("503", "500", "502", "504", "unavailable")
        ):
            self._consecutive_5xx_count += 1
            self._server_error_streak += 1
            self.stats["retryable_errors"] += 1
            self.stats["server_errors"] += 1
            self.stats["degraded"] = True
            if self._server_error_streak >= getattr(cfg, "SERVER_ERROR_CIRCUIT_THRESHOLD", 8):
                wait_time = getattr(cfg, "SERVER_ERROR_CIRCUIT_WAIT_SEC", 30)
                self.stats["circuit_breaker_trips"] += 1
                logger.warning(
                    f"🧯 Circuit breaker: {self._server_error_streak} server-side errors поспіль. "
                    f"Позначаю run як degraded і чекаю {wait_time}с.\nDetail: {detail}"
                )
                self._sleep(wait_time)
                self._server_error_streak = 0
            if self._consecutive_5xx_count >= 5:
                logger.warning(
                    f"⌛ Сервер перевантажений 5 разів поспіль (ключ {self._key_label(self._current_key)}). "
                    f"Переключення на наступний ключ...\n"
                    f"Detail: {detail}"
                )
                self._consecutive_5xx_count = 0
                try:
                    self.rotate_key()
                    return True
                except KeyExhaustedError:
                    self._last_terminal_error = KeyExhaustedError(
                        "Всі API ключі недоступні під час 5xx ротації."
                    )
                    self.stats["terminal_errors"] += 1
                    logger.error("❌ Всі API ключі недоступні під час 5xx ротації!")
                    return False
            else:
                logger.warning(
                    f"⏳ Сервер перевантажений (спроба {self._consecutive_5xx_count}/5, "
                    f"ключ {self._key_label(self._current_key)}). "
                    f"Очікування 2 сек без ротації ключа...\n"
                    f"Detail: {detail}"
                )
                self._sleep(2)
                return True

        # Невідома помилка — не ротуємо
        self.stats["non_retryable_errors"] += 1
        logger.error(
            f"❓ Невідома API помилка (не 429, не таймаут, не 5xx). Retry НЕ буде.\n"
            f"Detail: {detail}"
        )
        return False

    def generate_content(self, **kwargs):
        """
        Проксі для models.generate_content з автоматичним retry та ротацією.

        Args:
            **kwargs: Аргументи для genai.Client.models.generate_content()
                      Також може бути custom_rmp_limit.

        Returns:
            Відповідь від Gemini API.

        Raises:
            KeyExhaustedError: Якщо всі ключі вичерпані після усіх спроб.
            Exception: Якщо помилка не пов'язана з квотою/сервером.
        """
        custom_rmp_limit = kwargs.pop("custom_rmp_limit", None)

        # FIX #6: розумний cap на кількість спроб.
        # total_keys * 2 + 1 дає кожному ключу мінімум 2 шанси + 1 запасний,
        # але не більше cfg.MAX_API_RETRIES. Рекомендовано знизити MAX_API_RETRIES
        # у config до 10 (замість 50) щоб уникнути потенційного зависання на 100+ хв
        # при модельному rate limit з exponential backoff.
        max_attempts = min(
            self.rotator.total_keys_count * 2 + 1,
            cfg.MAX_API_RETRIES,
        )
        last_error: Exception | None = None

        for attempt in range(max_attempts):
            request_started = None
            try:
                # FIX #1 + #2: перевіряємо sliding window і записуємо таймстамп
                # ПЕРЕД запитом. Google рахує всі відправлені запити,
                # тому таймстамп потрапляє у вікно незалежно від результату.
                # Кожен ключ має окреме RPM-вікно, тому ротація не скидає
                # локальну історію запитів інших ключів.
                self.track_request(custom_rmp_limit)
                request_started = time.time()
                result = self._client.models.generate_content(**kwargs)
                self.record_model_latency(time.time() - request_started)
                self.mark_success()
                return result
            except Exception as e:
                if request_started is not None:
                    self.record_model_latency(time.time() - request_started)
                last_error = e
                if self.handle_api_error(e):
                    self.stats["retries"] += 1
                    logger.info(
                        f"🔁 Retry {attempt + 1}/{max_attempts} "
                        f"(з поточним або новим ключем)..."
                    )
                    continue
                if self._last_terminal_error:
                    raise self._last_terminal_error from e
                raise

        detail = self._safe_detail(repr(last_error), max_chars=500) if last_error else "unknown"
        self.stats["terminal_errors"] += 1
        self.stats["degraded"] = True
        raise GeminiRequestError(
            f"Gemini request failed after {max_attempts} attempts. Last error: {detail}"
        )


