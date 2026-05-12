"""Unified CLI for dataset generation, IDS runs, Wazuh runs, and reports."""

from __future__ import annotations

import argparse
import os
import sys
from typing import Any

try:
    from dotenv import load_dotenv
except ImportError:  # pragma: no cover - keeps --help usable in minimal envs.
    def load_dotenv(*_args: Any, **_kwargs: Any) -> bool:
        return False

from ids import config


if sys.platform == "win32" and hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")


def _dataset_defaults() -> dict[str, str]:
    return {
        "manifest": os.path.join(config.DATA_DIR, "dataset_manifest.json"),
        "log_file": os.path.join(config.DATA_DIR, "access_test.log"),
        "truth_file": os.path.join(config.DATA_DIR, "ground_truth.json"),
    }


def _ids_output(mode: str) -> str:
    filename = "ids_benchmark_report.json" if mode == "benchmark" else "ids_simulation_report.json"
    return os.path.join(config.BASE_DIR, "results", filename)


def _wazuh_output(mode: str) -> str:
    filename = "wazuh_benchmark_report.json" if mode == "benchmark" else "wazuh_simulation_report.json"
    return os.path.join(config.BASE_DIR, "results", filename)


def _mode_defaults(mode: str) -> tuple[str, int]:
    return ("count", 500) if mode == "benchmark" else ("time", 60)


def _print_wazuh_summary(report: dict[str, Any], mode: str) -> None:
    if not report.get("valid_run", True):
        print(f"Invalid Wazuh {mode} run: {report.get('invalid_reason')}")
        preflight = report.get("canary_preflight", {})
        print(
            "Canary preflight: "
            f"passed={preflight.get('passed')} | "
            f"web_alert_count={preflight.get('web_alert_count', 0)}"
        )
        raise SystemExit(2)

    print(
        f"Delivered: {report['delivered_events']} | "
        f"Suppressed: {report['suppressed_events_count']} | "
        f"Web alerts: {report.get('web_alert_count', 0)} | "
        f"F1: {report['metrics']['f1_score']:.4f}"
    )
    if "replay_timing_mode" in report:
        timing = report.get("timing_breakdown") or {}
        print(
            f"Timing mode: {report.get('replay_timing_mode')} | "
            f"replay sleep: {timing.get('scheduled_replay_sleep_sec', 0)} sec | "
            f"post-window wait: {timing.get('scheduled_post_window_wait_sec', 0)} sec"
        )


class _NullWazuhProgress:
    def __enter__(self) -> "_NullWazuhProgress":
        return self

    def __exit__(self, *_exc: object) -> None:
        return None

    def callback(self, _event: str, _payload: dict[str, Any]) -> None:
        return None


class _PlainWazuhProgress:
    def __init__(self) -> None:
        self._last_preflight_print = -10

    def __enter__(self) -> "_PlainWazuhProgress":
        return self

    def __exit__(self, *_exc: object) -> None:
        return None

    def _print(self, message: str) -> None:
        print(f"[wazuh] {message}", flush=True)

    def callback(self, event: str, payload: dict[str, Any]) -> None:
        if event == "docker_check":
            self._print("checking Docker")
        elif event == "manifest_ready":
            self._print(
                f"dataset={payload.get('dataset_id')} | "
                f"events={payload.get('event_count')} | "
                f"estimated_windows={payload.get('estimated_windows')}"
            )
        elif event == "setup_start":
            self._print(f"starting container {payload.get('container_name')}")
        elif event == "wazuh_wait":
            elapsed = int(float(payload.get("elapsed_sec", 0)))
            if elapsed == 0 or elapsed - self._last_preflight_print >= 10:
                self._last_preflight_print = elapsed
                self._print(
                    f"waiting for Wazuh ({payload.get('context')}) "
                    f"{elapsed}/{payload.get('timeout_sec')} sec"
                )
        elif event == "configure_start":
            self._print("configuring Wazuh harness")
        elif event == "preflight_start":
            self._last_preflight_print = -10
            self._print("running canary preflight")
        elif event == "preflight_tick":
            elapsed = int(float(payload.get("elapsed_sec", 0)))
            if elapsed == 0 or elapsed - self._last_preflight_print >= 10:
                self._last_preflight_print = elapsed
                self._print(
                    f"preflight {elapsed}/{payload.get('timeout_sec')} sec | "
                    f"web_alerts={payload.get('web_alert_count', 0)}"
                )
        elif event == "preflight_passed":
            self._print(
                f"preflight passed | web_alerts={payload.get('web_alert_count', 0)} | "
                f"rules={','.join(str(rule) for rule in payload.get('rule_ids', []))}"
            )
        elif event == "preflight_failed":
            self._print(f"preflight failed: {payload.get('reason')}")
        elif event == "replay_start":
            self._print(
                f"replay started | estimated_windows={payload.get('estimated_windows')} | "
                f"timing={payload.get('replay_timing_mode')}"
            )
        elif event == "replay_window_done":
            completed = int(payload.get("completed_windows", 0))
            total = payload.get("estimated_windows")
            should_print = completed == 1 or completed % 5 == 0 or (total and completed >= int(total))
            if should_print:
                self._print(
                    f"window {completed}/{total or '?'} | "
                    f"delivered={payload.get('delivered_events', 0)} | "
                    f"suppressed={payload.get('suppressed_events_count', 0)} | "
                    f"blocks={payload.get('block_events_count', 0)} | "
                    f"web_alerts={payload.get('web_alert_count', 0)}"
                )
        elif event == "replay_finalize_wait":
            self._print(
                f"waiting for final Wazuh alerts "
                f"(min={payload.get('wait_sec')} sec, timeout={payload.get('timeout_sec')} sec)"
            )
        elif event == "replay_finalize_tick":
            self._print(
                f"final drain {payload.get('elapsed_sec')}/{payload.get('timeout_sec')} sec | "
                f"web_alerts={payload.get('web_alert_count', 0)} | "
                f"stable={payload.get('stable_polls')}/{payload.get('required_stable_polls')}"
            )
        elif event == "alerts_parse_start":
            self._print("collecting final Wazuh alerts")
        elif event == "alerts_parsed":
            self._print(
                f"alerts parsed | web_alerts={payload.get('web_alert_count', 0)} | "
                f"blocked={payload.get('blocked_count', 0)} | "
                f"monitored={payload.get('monitored_count', 0)}"
            )
        elif event == "cleanup_start":
            self._print(f"removing container {payload.get('container_name')}")
        elif event == "report_written":
            self._print(f"report written: {payload.get('output_file')}")


class _RichWazuhProgress:
    def __init__(self) -> None:
        from rich.console import Console
        from rich.progress import (
            BarColumn,
            Progress,
            SpinnerColumn,
            TaskProgressColumn,
            TextColumn,
            TimeElapsedColumn,
            TimeRemainingColumn,
        )

        self._progress = Progress(
            SpinnerColumn(),
            TextColumn("[bold]{task.description}"),
            BarColumn(),
            TaskProgressColumn(),
            TimeElapsedColumn(),
            TimeRemainingColumn(),
            TextColumn("{task.fields[status]}"),
            console=Console(),
            refresh_per_second=4,
            transient=False,
        )
        self._overall_task: int | None = None
        self._replay_task: int | None = None
        self._estimated_windows: int | None = None

    def __enter__(self) -> "_RichWazuhProgress":
        self._progress.start()
        self._overall_task = self._progress.add_task(
            "Wazuh run",
            total=5,
            completed=0,
            status="starting",
        )
        return self

    def __exit__(self, *_exc: object) -> None:
        self._progress.stop()

    def _update_overall(self, completed: float, status: str, description: str = "Wazuh run") -> None:
        if self._overall_task is None:
            return
        self._progress.update(
            self._overall_task,
            completed=completed,
            description=description,
            status=status,
        )

    def _update_replay(
        self,
        *,
        completed: int | None = None,
        total: int | None = None,
        status: str,
    ) -> None:
        if self._replay_task is None:
            self._replay_task = self._progress.add_task(
                "Replay windows",
                total=total,
                completed=0,
                status=status,
            )
            return
        if total is not None:
            self._progress.update(self._replay_task, total=total)
        kwargs: dict[str, Any] = {"status": status}
        if completed is not None:
            kwargs["completed"] = completed
        self._progress.update(self._replay_task, **kwargs)

    def callback(self, event: str, payload: dict[str, Any]) -> None:
        if event == "docker_check":
            self._update_overall(0.1, "checking Docker")
        elif event == "manifest_ready":
            self._estimated_windows = payload.get("estimated_windows")
            self._update_overall(
                0.3,
                f"dataset {payload.get('dataset_id')} | events {payload.get('event_count')}",
            )
        elif event in {"setup_start", "container_start"}:
            self._update_overall(0.6, f"starting {payload.get('container_name')}", "Setup")
        elif event == "wazuh_wait":
            self._update_overall(
                0.8,
                f"{payload.get('context')} wait {payload.get('elapsed_sec')}/{payload.get('timeout_sec')} sec",
                "Setup",
            )
        elif event == "setup_done":
            self._update_overall(1.0, "container ready", "Setup")
        elif event == "configure_start":
            self._update_overall(1.3, "installing harness config", "Configure")
        elif event == "wazuh_restart":
            self._update_overall(
                1.7,
                f"restart attempt {payload.get('attempt')}/{payload.get('max_attempts')}",
                "Configure",
            )
        elif event == "configure_done":
            self._update_overall(2.0, "harness configured", "Configure")
        elif event == "preflight_start":
            self._update_overall(2.1, "canary attack line sent", "Preflight")
        elif event == "preflight_tick":
            self._update_overall(
                2.4,
                f"{payload.get('elapsed_sec')}/{payload.get('timeout_sec')} sec | "
                f"web alerts {payload.get('web_alert_count', 0)}",
                "Preflight",
            )
        elif event == "preflight_passed":
            self._update_overall(
                3.0,
                f"passed | rules {','.join(str(rule) for rule in payload.get('rule_ids', []))}",
                "Preflight",
            )
        elif event == "preflight_failed":
            self._update_overall(3.0, f"failed: {payload.get('reason')}", "Preflight")
        elif event == "replay_start":
            self._update_overall(
                3.1,
                f"injecting log windows | {payload.get('replay_timing_mode')}",
                "Replay",
            )
            total = payload.get("estimated_windows") or self._estimated_windows
            self._update_replay(total=total, status="starting")
        elif event == "replay_window_start":
            self._update_replay(
                status=(
                    f"window {payload.get('window_index')}/{payload.get('estimated_windows') or '?'} | "
                    f"events {payload.get('event_count', 0)}"
                )
            )
        elif event == "replay_window_done":
            total = payload.get("estimated_windows") or self._estimated_windows
            completed = int(payload.get("completed_windows", payload.get("window_index", 0)))
            if total is not None and completed > int(total):
                total = completed
            self._update_replay(
                completed=completed,
                total=total,
                status=(
                    f"delivered {payload.get('delivered_events', 0)} | "
                    f"suppressed {payload.get('suppressed_events_count', 0)} | "
                    f"blocks {payload.get('block_events_count', 0)} | "
                    f"web alerts {payload.get('web_alert_count', 0)}"
                ),
            )
        elif event == "replay_finalize_wait":
            self._update_overall(
                4.2,
                f"drain min {payload.get('wait_sec')} sec | timeout {payload.get('timeout_sec')} sec",
                "Finalize",
            )
        elif event == "replay_finalize_tick":
            self._update_overall(
                4.3,
                f"web alerts {payload.get('web_alert_count', 0)} | "
                f"stable {payload.get('stable_polls')}/{payload.get('required_stable_polls')}",
                "Finalize",
            )
        elif event == "alerts_parse_start":
            self._update_overall(4.5, "collecting alerts.json", "Finalize")
        elif event == "alerts_parsed":
            self._update_overall(
                4.7,
                f"web alerts {payload.get('web_alert_count', 0)} | "
                f"blocked {payload.get('blocked_count', 0)}",
                "Finalize",
            )
        elif event == "cleanup_start":
            self._update_overall(4.9, f"removing {payload.get('container_name')}", "Cleanup")
        elif event == "report_written":
            self._update_overall(5.0, f"report {payload.get('output_file')}", "Done")
            if self._replay_task is not None:
                self._progress.update(self._replay_task, status="done")


def _build_wazuh_progress(enabled: bool) -> _NullWazuhProgress | _PlainWazuhProgress | _RichWazuhProgress:
    if not enabled:
        return _NullWazuhProgress()
    if not getattr(sys.stdout, "isatty", lambda: False)():
        return _PlainWazuhProgress()
    try:
        return _RichWazuhProgress()
    except ImportError:
        return _PlainWazuhProgress()


def cmd_generate_dataset(args: argparse.Namespace) -> None:
    from comparison import dataset_generator

    dataset_generator.main(
        [
            "--seed",
            str(args.seed),
            "--output-log",
            args.output_log,
            "--truth-file",
            args.truth_file,
            "--manifest-file",
            args.manifest_file,
        ]
    )


def cmd_run_ids(args: argparse.Namespace) -> None:
    load_dotenv(config.ENV_FILE)

    from ids.infrastructure.logger import setup_logging
    from ids.runtime import run_ids_replay

    window_mode, window_value = _mode_defaults(args.mode)
    window_mode = args.window_mode or window_mode
    window_value = args.window_value if args.window_value is not None else window_value
    output = args.output or _ids_output(args.mode)

    setup_logging(enable_console=True)
    report = run_ids_replay(
        manifest_path=args.manifest,
        log_path=args.log_file,
        truth_path=args.truth_file,
        output_file=output,
        mode=args.mode,
        window_mode=window_mode,
        window_value=window_value,
        block_duration_sec=args.block_duration_sec,
        enable_suppression=True,
        clear_state=True,
    )

    print(f"Saved IDS {args.mode} report to: {output}")
    print(
        f"Delivered: {report['delivered_events']} | "
        f"Suppressed: {report['suppressed_events_count']} | "
        f"F1: {report['metrics']['f1_score']:.4f}"
    )


def cmd_run_wazuh(args: argparse.Namespace) -> None:
    from wazuh.runtime import run_wazuh_replay

    window_mode, window_value = _mode_defaults(args.mode)
    window_mode = args.window_mode or window_mode
    window_value = args.window_value if args.window_value is not None else window_value
    output = args.output or _wazuh_output(args.mode)
    container_name = args.container_name or (
        "wazuh_thesis_benchmark" if args.mode == "benchmark" else "wazuh_thesis_simulation"
    )
    replay_delays_enabled = args.replay_delays
    if replay_delays_enabled is None:
        replay_delays_enabled = args.mode == "simulation"
    post_window_wait_sec = args.post_window_wait_sec
    if post_window_wait_sec is None:
        post_window_wait_sec = 2.0 if args.mode == "simulation" else 0.75
    final_drain_wait_sec = args.final_drain_wait_sec
    if final_drain_wait_sec is None:
        final_drain_wait_sec = 10.0 if args.mode == "benchmark" and not replay_delays_enabled else 5.0
    final_drain_timeout_sec = args.final_drain_timeout_sec
    if final_drain_timeout_sec is None:
        final_drain_timeout_sec = 90.0 if args.mode == "benchmark" and not replay_delays_enabled else 15.0

    with _build_wazuh_progress(not args.no_progress) as progress:
        progress_callback = None if args.no_progress else progress.callback
        report = run_wazuh_replay(
            manifest_path=args.manifest,
            log_path=args.log_file,
            truth_path=args.truth_file,
            output_file=output,
            mode=args.mode,
            window_mode=window_mode,
            window_value=window_value,
            block_duration_sec=args.block_duration_sec,
            enable_suppression=True,
            time_compression_factor=args.time_compression_factor,
            block_level_threshold=args.block_level_threshold,
            container_name=container_name,
            host_monitored_log=args.monitored_log,
            replay_delays_enabled=replay_delays_enabled,
            post_window_wait_sec=post_window_wait_sec,
            final_drain_wait_sec=final_drain_wait_sec,
            final_drain_timeout_sec=final_drain_timeout_sec,
            final_drain_poll_sec=args.final_drain_poll_sec,
            final_drain_stable_polls=args.final_drain_stable_polls,
            progress_callback=progress_callback,
        )

    print(f"Saved Wazuh {args.mode} report to: {output}")
    _print_wazuh_summary(report, args.mode)


def cmd_aggregate(args: argparse.Namespace) -> None:
    from comparison import aggregate

    aggregate.main(
        [
            "--ids-benchmark",
            args.ids_benchmark,
            "--ids-simulation",
            args.ids_simulation,
            "--wazuh-benchmark",
            args.wazuh_benchmark,
            "--wazuh-simulation",
            args.wazuh_simulation,
            "--out-dir",
            args.out_dir,
        ]
    )


def cmd_deep_analysis(args: argparse.Namespace) -> None:
    from comparison import deep_analysis

    deep_analysis.main(
        [
            "--ids-report",
            args.ids_report,
            "--wazuh-report",
            args.wazuh_report,
            "--truth-file",
            args.truth_file,
            "--log-file",
            args.log_file,
            "--output",
            args.output,
        ]
    )


def build_parser() -> argparse.ArgumentParser:
    defaults = _dataset_defaults()
    results_dir = os.path.join(config.BASE_DIR, "results")

    parser = argparse.ArgumentParser(
        prog="python -m comparison.cli",
        description="IDS Framework vs Wazuh comparison commands.",
    )
    subcommands = parser.add_subparsers(dest="command", required=True)

    dataset = subcommands.add_parser("generate-dataset", help="Build access_test.log, ground_truth.json, and manifest.")
    dataset.add_argument("--seed", type=int, default=42)
    dataset.add_argument("--output-log", default=defaults["log_file"])
    dataset.add_argument("--truth-file", default=defaults["truth_file"])
    dataset.add_argument("--manifest-file", default=defaults["manifest"])
    dataset.set_defaults(func=cmd_generate_dataset)

    ids = subcommands.add_parser("run-ids", help="Run IDS benchmark or online simulation.")
    ids.add_argument("--mode", choices=["benchmark", "simulation"], required=True)
    ids.add_argument("--manifest", default=defaults["manifest"])
    ids.add_argument("--log-file", default=defaults["log_file"])
    ids.add_argument("--truth-file", default=defaults["truth_file"])
    ids.add_argument("--window-mode", choices=["count", "time"])
    ids.add_argument("--window-value", type=int)
    ids.add_argument("--block-duration-sec", type=int, default=config.DEFAULT_BLOCK_DURATION_SEC)
    ids.add_argument("--output")
    ids.set_defaults(func=cmd_run_ids)

    wazuh = subcommands.add_parser("run-wazuh", help="Run Wazuh benchmark or online simulation.")
    wazuh.add_argument("--mode", choices=["benchmark", "simulation"], required=True)
    wazuh.add_argument("--manifest", default=defaults["manifest"])
    wazuh.add_argument("--log-file", default=defaults["log_file"])
    wazuh.add_argument("--truth-file", default=defaults["truth_file"])
    wazuh.add_argument("--window-mode", choices=["count", "time"])
    wazuh.add_argument("--window-value", type=int)
    wazuh.add_argument("--block-duration-sec", type=int, default=config.DEFAULT_BLOCK_DURATION_SEC)
    wazuh.add_argument(
        "--time-compression-factor",
        type=float,
        default=30.0,
        help="Compressed replay factor used only when replay delays are enabled.",
    )
    wazuh.add_argument("--block-level-threshold", type=int, default=7)
    wazuh.add_argument("--container-name")
    replay_delay_group = wazuh.add_mutually_exclusive_group()
    replay_delay_group.add_argument(
        "--replay-delays",
        dest="replay_delays",
        action="store_true",
        default=None,
        help="Preserve compressed inter-event delays during log injection.",
    )
    replay_delay_group.add_argument(
        "--no-replay-delays",
        dest="replay_delays",
        action="store_false",
        default=None,
        help="Inject each replay window as fast as Docker accepts it.",
    )
    wazuh.add_argument(
        "--post-window-wait-sec",
        type=float,
        help="Seconds to wait after each replay window before polling active-response events. "
        "Defaults to 0.75 for benchmark ingestion backpressure and 2 for simulation.",
    )
    wazuh.add_argument(
        "--final-drain-wait-sec",
        type=float,
        help="Minimum final drain wait before accepting stable Wazuh alerts. "
        "Defaults to 10 for offline benchmark and 5 for simulation.",
    )
    wazuh.add_argument(
        "--final-drain-timeout-sec",
        type=float,
        help="Maximum final drain wait for Wazuh alerts. "
        "Defaults to 90 for offline benchmark and 15 otherwise.",
    )
    wazuh.add_argument(
        "--final-drain-poll-sec",
        type=float,
        default=2.0,
        help="Polling interval while waiting for final Wazuh alerts to stabilize.",
    )
    wazuh.add_argument(
        "--final-drain-stable-polls",
        type=int,
        default=3,
        help="Number of consecutive unchanged alert polls required before final parsing.",
    )
    wazuh.add_argument(
        "--no-progress",
        action="store_true",
        help="Disable live progress output and keep only the final summary.",
    )
    wazuh.add_argument(
        "--monitored-log",
        default=os.path.join(config.DATA_DIR, "wazuh_monitored.log"),
        help="Deprecated compatibility option; Wazuh uses container-owned /tmp/wazuh_monitored.log.",
    )
    wazuh.add_argument("--output")
    wazuh.set_defaults(func=cmd_run_wazuh)

    aggregate = subcommands.add_parser("aggregate", help="Aggregate IDS/Wazuh reports into JSON and CSV tables.")
    aggregate.add_argument("--ids-benchmark", default=os.path.join(results_dir, "ids_benchmark_report.json"))
    aggregate.add_argument("--ids-simulation", default=os.path.join(results_dir, "ids_simulation_report.json"))
    aggregate.add_argument("--wazuh-benchmark", default=os.path.join(results_dir, "wazuh_benchmark_report.json"))
    aggregate.add_argument("--wazuh-simulation", default=os.path.join(results_dir, "wazuh_simulation_report.json"))
    aggregate.add_argument("--out-dir", default=os.path.join(results_dir, "aggregate"))
    aggregate.set_defaults(func=cmd_aggregate)

    deep = subcommands.add_parser("deep-analysis", help="Build detailed comparative analysis.")
    deep.add_argument("--ids-report", default=os.path.join(results_dir, "ids_simulation_report.json"))
    deep.add_argument("--wazuh-report", default=os.path.join(results_dir, "wazuh_simulation_report.json"))
    deep.add_argument("--truth-file", default=defaults["truth_file"])
    deep.add_argument("--log-file", default=defaults["log_file"])
    deep.add_argument("--output", default=os.path.join(results_dir, "deep_comparative_analysis.json"))
    deep.set_defaults(func=cmd_deep_analysis)

    return parser


def main(argv: list[str] | None = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()

