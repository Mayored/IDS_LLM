"""
print_batch_prompt.py - diagnostic script for viewing prompts "as the API sees them".

Shows SYSTEM_INSTRUCTION and the final USER PROMPT after the actual IDS Framework
Level 1 pipeline:
  1. Batched log reading
  2. HTTP-aware compact compression
  3. PII sanitization
  4. Final prompt construction

The script is intended for dissertation/demo use: it makes the compression effect
visible by printing raw-batch size, compressed-summary size, token estimates, and
the exact prompt passed to WatchmanAgent.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Any


def _force_utf8_console() -> None:
    """Enable UTF-8 output on Windows consoles when supported."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")


_force_utf8_console()

# -----------------------------------------------------------------
# Path setup: this script lives in IDS_Framework/scripts/.
# Project root is one directory above scripts/.
# -----------------------------------------------------------------
PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from ids import config
from ids.preprocessing import log_processor
from ids.preprocessing.sanitizer import AdvancedSanitizer


# =================================================================
# Level 1 demo defaults. All of them can be overridden from CLI.
# =================================================================
BATCH_SIZE = config.BATCH_SIZE
DEFAULT_LOG_FILE = PROJECT_ROOT / "data" / "access_test.log"
SANITIZE_ENABLED = True
SANITIZE_VERBOSE = False
TARGET_BATCH = 1
RAW_PREVIEW_LINES = 12


def parse_args() -> argparse.Namespace:
    """Parse CLI arguments."""
    parser = argparse.ArgumentParser(
        description="Діагностика промптів IDS Framework: демонстрація Level 1 compression",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=f"""
Приклади:
  python scripts/print_batch_prompt.py
  python scripts/print_batch_prompt.py --batch-size 100
  python scripts/print_batch_prompt.py --batch-size 300 --batch-num 2
  python scripts/print_batch_prompt.py --log-file data/access.log --no-sanitize
  python scripts/print_batch_prompt.py --stats-only

Поточний root проєкту:
  {PROJECT_ROOT}
        """,
    )
    parser.add_argument(
        "--batch-size",
        "-b",
        type=int,
        default=BATCH_SIZE,
        help=f"Number of log lines per batch. Default: {BATCH_SIZE}",
    )
    parser.add_argument(
        "--log-file",
        "-f",
        type=str,
        default=str(DEFAULT_LOG_FILE),
        help=f"Path to log file. Default: {DEFAULT_LOG_FILE}",
    )
    parser.add_argument(
        "--batch-num",
        "-n",
        type=int,
        default=TARGET_BATCH,
        help=f"Batch number to show. 1-based; 0 is accepted as first batch. Default: {TARGET_BATCH}",
    )
    parser.add_argument(
        "--no-sanitize",
        action="store_true",
        help="Disable PII sanitization and show the raw compressed summary.",
    )
    parser.add_argument(
        "--sanitize-verbose",
        action="store_true",
        default=SANITIZE_VERBOSE,
        help="Print sanitizer's verbose report when PII is found.",
    )
    parser.add_argument(
        "--stats-only",
        action="store_true",
        help="Print only size/token statistics, not full prompts.",
    )
    parser.add_argument(
        "--no-system",
        action="store_true",
        help="Do not print SYSTEM_INSTRUCTION; print only USER PROMPT.",
    )
    parser.add_argument(
        "--raw-preview-lines",
        type=int,
        default=RAW_PREVIEW_LINES,
        help=f"How many raw log lines to preview before compression. Default: {RAW_PREVIEW_LINES}",
    )
    parser.add_argument(
        "--no-history",
        action="store_true",
        help=(
            "Do not replay previous batches before the target batch. By default, previous "
            "batches are compressed first so cross-batch behavioral flags match runtime behavior."
        ),
    )
    parser.add_argument(
        "--respect-state",
        action="store_true",
        help=(
            "Respect data/ids_state.json and persisted blocked entities. By default, the "
            "diagnostic run starts from line 0 without modifying the state file."
        ),
    )
    return parser.parse_args()


def resolve_log_file(path_value: str) -> Path:
    """Resolve absolute or project-root-relative log path."""
    path = Path(path_value)
    if not path.is_absolute():
        path = PROJECT_ROOT / path
    return path.resolve()


def count_tokens_approx(text_or_len: str | int) -> int:
    """Approximate token count using the usual rough 4 chars/token estimate."""
    length = text_or_len if isinstance(text_or_len, int) else len(text_or_len)
    return max(1, length // 4) if length else 0


def format_size(chars: int) -> str:
    """Format character count with a KB approximation."""
    if chars >= 1024:
        return f"{chars:,} chars (~{chars / 1024:.1f} KB)"
    return f"{chars:,} chars"


def print_separator(title: str = "", char: str = "=", width: int = 88) -> None:
    """Print a simple console separator."""
    if not title:
        print(char * width)
        return
    if len(title) + 2 >= width:
        print(title)
        print(char * width)
        return
    left = (width - len(title) - 2) // 2
    right = width - len(title) - 2 - left
    print(f"{char * left} {title} {char * right}")


def unpack_batch(item: Any) -> tuple[list[str], int | None]:
    """Handle both current tuple output and legacy list-only demo output."""
    if (
        isinstance(item, tuple)
        and len(item) == 2
        and isinstance(item[0], list)
    ):
        return item[0], item[1]
    if isinstance(item, list):
        return item, None
    raise TypeError(f"Unexpected batch item from read_logs_in_batches: {type(item)!r}")


def sanitize_summary(text: str, enabled: bool, verbose: bool) -> tuple[str, Any | None]:
    """Run the actual project sanitizer when enabled."""
    if not enabled:
        return text, None
    sanitizer = AdvancedSanitizer(
        enabled=config.SANITIZE_BEFORE_CLOUD,
        verbose=verbose,
    )
    return sanitizer.sanitize(text)


def print_raw_preview(logs: list[str], max_lines: int) -> None:
    """Print a small raw-batch preview for before/after comparison."""
    if max_lines <= 0:
        return
    print()
    print_separator(f"RAW LOG PREVIEW ({min(max_lines, len(logs))}/{len(logs)} lines)")
    for line in logs[:max_lines]:
        print(line)
    if len(logs) > max_lines:
        print(f"... skipped {len(logs) - max_lines} raw lines")


def main() -> int:
    args = parse_args()

    if args.batch_size <= 0:
        print("--batch-size must be > 0")
        return 2

    target_batch = args.batch_num if args.batch_num > 0 else 1
    log_file = resolve_log_file(args.log_file)
    sanitize_enabled = SANITIZE_ENABLED and not args.no_sanitize

    if not log_file.exists():
        print(f"Log file not found: {log_file}")
        print("Pass another path with --log-file.")
        return 1

    print_separator("LEVEL 1 PROMPT DIAGNOSTICS")
    print(f"Project root:        {PROJECT_ROOT}")
    print(f"Log file:            {log_file}")
    print(f"Batch size:          {args.batch_size}")
    print(f"Target batch:        #{target_batch}")
    print(f"Replay prior state:  {'no' if args.no_history else 'yes'}")
    print(f"Respect ids_state:   {'yes' if args.respect_state else 'no'}")
    print(f"PII sanitization:    {'on' if sanitize_enabled else 'off'}")
    print(f"Model:               {config.MODEL_NAME}")
    print(f"Temperature:         {config.TEMPERATURE}")
    print(f"Thinking level:      {config.THINKING_LEVEL}")
    print_separator()

    original_batch_size = config.BATCH_SIZE
    original_load_processing_state = log_processor.load_processing_state
    original_blocked_entities = set(log_processor.BLOCKED_ENTITIES)

    config.BATCH_SIZE = args.batch_size
    log_processor.reset_behavioral_state()

    if not args.respect_state:
        log_processor.BLOCKED_ENTITIES.clear()
        log_processor.load_processing_state = lambda: {
            "last_line": 0,
            "blocked_entities": [],
            "monitored_entities": [],
        }

    try:
        logs_generator = log_processor.read_logs_in_batches(
            str(log_file),
            batch_size=args.batch_size,
        )

        selected_logs: list[str] | None = None
        selected_position: int | None = None

        print(f"\nReading batch #{target_batch}...")
        for current_batch in range(1, target_batch + 1):
            try:
                batch_item = next(logs_generator)
            except StopIteration:
                if current_batch == 1:
                    print("The log file produced no batches after whitelist/state filtering.")
                else:
                    print(f"Batch #{target_batch} does not exist; only {current_batch - 1} batches available.")
                return 1

            logs, position = unpack_batch(batch_item)

            if current_batch < target_batch and not args.no_history:
                # Seed cross-batch behavioral state exactly as the runtime pipeline does.
                log_processor.compress_batch_with_drain3(logs)
                continue

            if current_batch == target_batch:
                selected_logs = logs
                selected_position = position

        assert selected_logs is not None

        raw_batch_text = "\n".join(selected_logs)
        print(f"Read log lines:      {len(selected_logs)}")
        if selected_position is not None:
            print(f"File line position:  {selected_position}")
        print(f"Raw batch size:      {format_size(len(raw_batch_text))}")
        print_raw_preview(selected_logs, args.raw_preview_lines)

        print()
        print_separator("LEVEL 1 COMPRESSED SUMMARY")
        compressed_summary = log_processor.compress_batch_with_drain3(selected_logs)
        print(compressed_summary)

        sanitized_summary, san_report = sanitize_summary(
            compressed_summary,
            enabled=sanitize_enabled,
            verbose=args.sanitize_verbose,
        )

        user_prompt = (
            f"Ось новий стиснутий батч логів:\n\n"
            f"{sanitized_summary}\n\n"
            f"Проаналізуй і дій."
        )
        system_prompt = config.SYSTEM_INSTRUCTION.strip()

        raw_chars = len(raw_batch_text)
        compressed_chars = len(compressed_summary)
        sanitized_chars = len(sanitized_summary)
        user_chars = len(user_prompt)
        total_chars = len(system_prompt) + user_chars
        compression_ratio = (
            raw_chars / compressed_chars if compressed_chars else 0
        )

        print()
        print_separator("SIZE / TOKEN STATS")
        print(f"Raw selected batch:       {format_size(raw_chars)}")
        print(f"Compressed Level 1 block: {format_size(compressed_chars)}")
        print(f"After PII sanitization:   {format_size(sanitized_chars)}")
        print(f"Compression ratio:        {compression_ratio:.2f}x raw/compressed")
        if san_report is not None and san_report.pii_found:
            print(f"PII masked:               {san_report.total_masked}")
            print(f"PII by type:              {san_report.masked_by_type}")
        elif sanitize_enabled:
            print("PII masked:               0")
        else:
            print("PII sanitization:         disabled")

        print(f"SYSTEM_INSTRUCTION:       {format_size(len(system_prompt))}")
        print(f"                         ~{count_tokens_approx(system_prompt):,} tokens")
        print(f"USER PROMPT:              {format_size(user_chars)}")
        print(f"                         ~{count_tokens_approx(user_prompt):,} tokens")
        print(f"TOTAL system + user:      {format_size(total_chars)}")
        print(f"                         ~{count_tokens_approx(total_chars):,} tokens")
        print_separator()

        if args.stats_only:
            print("\n--stats-only: full prompt output skipped.")
            return 0

        if not args.no_system:
            print()
            print_separator("SYSTEM_INSTRUCTION")
            print(system_prompt)

        print()
        print_separator(f"USER PROMPT - BATCH #{target_batch} AS API INPUT")
        print(user_prompt)
        print_separator()
        return 0

    finally:
        config.BATCH_SIZE = original_batch_size
        log_processor.load_processing_state = original_load_processing_state
        log_processor.BLOCKED_ENTITIES.clear()
        log_processor.BLOCKED_ENTITIES.update(original_blocked_entities)
        log_processor.reset_behavioral_state()


if __name__ == "__main__":
    raise SystemExit(main())
