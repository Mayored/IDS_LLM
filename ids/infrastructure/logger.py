"""
Logging — модуль централізованого логування IDS Framework.

Налаштовує одночасне логування в:
  • Консоль — з кольоровим форматуванням через Rich + мітки часу
  • Файл   — ротаційний лог з повною деталізацією (logs/ids_framework.log)

Рівні логування:
  • DEBUG   — деталі ротації ключів, внутрішні дії
  • INFO    — нормальна робота, ініціалізація, результати аналізу
  • WARNING — rate limits, підозрілі події, аномалії
  • ERROR   — критичні помилки, вичерпання ключів
  • CRITICAL — повна відмова системи

Usage:
    from ids.infrastructure.logger import setup_logging
    setup_logging()  # Викликається один раз при старті

    # В будь-якому модулі:
    import logging
    logger = logging.getLogger(__name__)
    logger.info("Повідомлення")
"""

import os
import sys
import logging
import unicodedata
from logging.handlers import RotatingFileHandler
from datetime import datetime

from rich.console import Console

from ids import config as cfg

# Єдиний екземпляр Console для всього фреймворку.
# Використовується RichConsoleHandler та progress output у CLI runtime.
CONSOLE = Console()
IDS_HANDLER_MARKER = "_ids_framework_handler"


def _fix_windows_encoding() -> None:
    """
    Виправляє кодування stdout/stderr на Windows.

    Windows cmd/powershell за замовчуванням використовують cp1251/cp866,
    що не підтримує emoji та багато Unicode-символів. Ця функція
    перемикає stdout/stderr на UTF-8 для коректного виводу.
    """
    if sys.platform == "win32":
        try:
            # Встановлюємо UTF-8 для виводу
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
            sys.stderr.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, OSError):
            # Python < 3.7 або redirected streams
            pass


# =====================================================================
# Константи
# =====================================================================
LOGS_DIR = os.path.join(cfg.BASE_DIR, "logs")
LOG_FILE = os.path.join(LOGS_DIR, "ids_framework.log")

# Формати логування
FILE_FORMAT = (
    "%(asctime)s | %(levelname)-8s | %(name)-25s | %(message)s"
)
FILE_DATE_FORMAT = "%Y-%m-%d %H:%M:%S"

# Розмір та кількість ротаційних файлів
MAX_LOG_FILE_SIZE = 10 * 1024 * 1024  # 10 MB
BACKUP_COUNT = 5  # Зберігати останні 5 ротаційних файлів


class CleanFileFormatter(logging.Formatter):
    """
    Форматер для файлу: прибирає Rich-розмітку та emoji
    для чистих текстових логів.
    """

    # Символи Rich-розмітки, які потрібно прибрати
    RICH_TAGS = [
        "[bold red]", "[/bold red]", "[bold green]", "[/bold green]",
        "[bold yellow]", "[/bold yellow]", "[bold cyan]", "[/bold cyan]",
        "[bold magenta]", "[/bold magenta]", "[bold white]", "[/bold white]",
        "[bold blue]", "[/bold blue]",
        "[dim yellow]", "[/dim yellow]", "[dim cyan]", "[/dim cyan]",
        "[dim white]", "[/dim white]", "[dim blue]", "[/dim blue]",
        "[dim]", "[/dim]", "[red]", "[/red]", "[green]", "[/green]",
        "[yellow]", "[/yellow]", "[cyan]", "[/cyan]",
        "[bold]", "[/bold]", "[/]",
    ]
    @staticmethod
    def _strip_symbol_emoji(text: str) -> str:
        return "".join(
            char
            for char in text
            if unicodedata.category(char) != "So"
            and not (0xFE00 <= ord(char) <= 0xFE0F)
        )

    def format(self, record: logging.LogRecord) -> str:
        formatted = super().format(record)
        # Видаляємо Rich-теги з повідомлення
        for tag in self.RICH_TAGS:
            formatted = formatted.replace(tag, "")
        return self._strip_symbol_emoji(formatted)


class RichConsoleHandler(logging.Handler):
    """
    Handler для виведення логів у консоль через Rich.

    Додає мітки часу та кольорове форматування
    в залежності від рівня логування.

    На Windows cp1251 автоматично падає на plain print,
    якщо Rich не може вивести символи.
    """

    LEVEL_STYLES = {
        logging.DEBUG:    ("dim white",    "DEBUG   "),
        logging.INFO:     ("white",        "INFO    "),
        logging.WARNING:  ("bold yellow",  "WARNING "),
        logging.ERROR:    ("bold red",     "ERROR   "),
        logging.CRITICAL: ("bold red on white", "CRITICAL"),
    }

    # Mapping рівнів для plain-text fallback
    LEVEL_PREFIXES = {
        logging.DEBUG:    "DEBUG   ",
        logging.INFO:     "INFO    ",
        logging.WARNING:  "WARNING ",
        logging.ERROR:    "ERROR   ",
        logging.CRITICAL: "CRITICAL",
    }

    def __init__(self):
        super().__init__()
        self._console = CONSOLE

    def emit(self, record: logging.LogRecord) -> None:
        try:
            style, level_label = self.LEVEL_STYLES.get(
                record.levelno, ("white", "INFO    ")
            )
            timestamp = datetime.now().strftime("%H:%M:%S")
            module = record.name.split(".")[-1][:15]

            msg = self.format(record)

            try:
                self._console.print(
                    f"[dim]{timestamp}[/] [{style}]{level_label}[/{style}] "
                    f"[dim cyan]{module:<15}[/] {msg}"
                )
            except UnicodeEncodeError:
                # Fallback для Windows cp1251 — прибираємо emoji та виводимо plain text
                clean_msg = msg.encode("ascii", errors="replace").decode("ascii")
                prefix = self.LEVEL_PREFIXES.get(record.levelno, "INFO    ")
                print(f"{timestamp} {prefix} {module:<15} {clean_msg}")
        except Exception:
            self.handleError(record)


def setup_logging(
    console_level: int = logging.INFO,
    file_level: int = logging.DEBUG,
    enable_file: bool = True,
    enable_console: bool = True,
) -> None:
    """
    Налаштовує централізоване логування для всього IDS Framework.

    Args:
        console_level: Мінімальний рівень логів у консоль (default: INFO).
        file_level: Мінімальний рівень логів у файл (default: DEBUG).
        enable_file: Чи вмикати логування в файл.
        enable_console: Чи вмикати логування в консоль.
    """
    # Виправляємо кодування на Windows (cp1251/cp866 → UTF-8)
    _fix_windows_encoding()

    # Створюємо директорію для логів
    if enable_file:
        os.makedirs(LOGS_DIR, exist_ok=True)

    # Кореневий логер
    root_logger = logging.getLogger()
    root_logger.setLevel(logging.DEBUG)  # Пропускаємо все, фільтрують handlers

    # Очищаємо тільки handlers, які додала сама IDS. Зовнішні handlers
    # pytest/IDE/інших бібліотек не чіпаємо, але повторний setup_logging()
    # не створює дублікатів.
    for handler in list(root_logger.handlers):
        if getattr(handler, IDS_HANDLER_MARKER, False):
            root_logger.removeHandler(handler)
            handler.close()

    # --- File Handler ---
    if enable_file:
        file_handler = RotatingFileHandler(
            LOG_FILE,
            maxBytes=MAX_LOG_FILE_SIZE,
            backupCount=BACKUP_COUNT,
            encoding="utf-8",
        )
        file_handler.setLevel(file_level)
        file_handler.setFormatter(
            CleanFileFormatter(fmt=FILE_FORMAT, datefmt=FILE_DATE_FORMAT)
        )
        setattr(file_handler, IDS_HANDLER_MARKER, True)
        root_logger.addHandler(file_handler)

    # --- Console Handler через Rich ---
    if enable_console:
        console_handler = RichConsoleHandler()
        console_handler.setLevel(console_level)
        # Формат для консолі — тільки повідомлення (час та рівень додає RichConsoleHandler)
        console_handler.setFormatter(logging.Formatter("%(message)s"))
        setattr(console_handler, IDS_HANDLER_MARKER, True)
        root_logger.addHandler(console_handler)

    # Глушимо зайві логи від бібліотек
    logging.getLogger("chromadb").setLevel(logging.WARNING)
    logging.getLogger("urllib3").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("google").setLevel(logging.WARNING)
    logging.getLogger("grpc").setLevel(logging.WARNING)
    logging.getLogger("models").setLevel(logging.WARNING)

    # Стартове повідомлення
    logger = logging.getLogger("ids_framework")
    logger.info(f"Логування ініціалізовано (консоль: {logging.getLevelName(console_level)}, "
                f"файл: {LOG_FILE if enable_file else 'ВИМКНЕНО'})")


