"""Aggregate benchmark/simulation reports without mixing execution modes."""

from __future__ import annotations

import argparse
import csv
import json
import os
from typing import Any


SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_DIR = os.path.dirname(SCRIPT_DIR)
RESULTS_DIR = os.path.join(PROJECT_DIR, "results")


def load_json(path: str) -> dict[str, Any]:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def summarize(report: dict[str, Any]) -> dict[str, Any]:
    metrics = report.get("metrics", {})
    entity_level = report.get("entity_level") or metrics
    event_level = report.get("event_level") or {}
    response_level = report.get("response_level") or {}
    quality_flags = report.get("quality_flags") or {}
    run_metadata = report.get("run_metadata") or {}
    api = report.get("api_instrumentation") or {}
    timing = report.get("timing_breakdown") or {}
    final_drain = report.get("final_drain") or {}
    response_summary = report.get("response_policy_summary") or {}
    suppressed_by_entity = response_summary.get("suppressed_by_entity") or {}
    engine = report.get("engine")
    valid_run = report.get("valid_run", True)
    invalid_reason = report.get("invalid_reason")
    if "Wazuh" in str(engine) and "valid_run" not in report:
        valid_run = False
        invalid_reason = "legacy Wazuh report missing canary preflight validation"

    return {
        "engine": engine,
        "mode": report.get("mode"),
        "valid_run": valid_run,
        "invalid_reason": invalid_reason,
        "dataset_id": report.get("dataset_id"),
        "window_mode": report.get("window_mode"),
        "window_value": report.get("window_value"),
        "delivered_events": report.get("delivered_events"),
        "suppressed_events_count": report.get("suppressed_events_count"),
        "suppressed_entity_count": len(suppressed_by_entity),
        "suppression_enabled": report.get("suppression_enabled"),
        "suppression_mode": report.get("suppression_mode"),
        "suppression_applies_to": ",".join(report.get("suppression_applies_to") or []),
        "block_duration_sec": report.get("block_duration_sec"),
        "execution_time_sec": report.get("execution_time_sec"),
        "speed_lines_per_sec": report.get("speed_lines_per_sec"),
        "replay_timing_mode": report.get("replay_timing_mode") or run_metadata.get("replay_timing_mode"),
        "replay_delays_enabled": report.get("replay_delays_enabled") if "replay_delays_enabled" in report else run_metadata.get("replay_delays_enabled"),
        "post_window_wait_sec": report.get("post_window_wait_sec") if "post_window_wait_sec" in report else run_metadata.get("post_window_wait_sec"),
        "final_drain_wait_sec": report.get("final_drain_wait_sec") if "final_drain_wait_sec" in report else run_metadata.get("final_drain_wait_sec"),
        "final_drain_timeout_sec": report.get("final_drain_timeout_sec") if "final_drain_timeout_sec" in report else run_metadata.get("final_drain_timeout_sec"),
        "final_drain_reason": final_drain.get("reason"),
        "final_drain_polls": final_drain.get("polls"),
        "scheduled_replay_sleep_sec": timing.get("scheduled_replay_sleep_sec"),
        "actual_replay_sleep_sec": timing.get("actual_replay_sleep_sec"),
        "scheduled_post_window_wait_sec": timing.get("scheduled_post_window_wait_sec"),
        "actual_post_window_wait_sec": timing.get("actual_post_window_wait_sec"),
        "actual_final_drain_wait_sec": timing.get("actual_final_drain_wait_sec"),
        "total_wall_clock_sec": timing.get("total_wall_clock_sec"),
        "blocked_count": len(report.get("blocked_ips", [])),
        "monitored_count": len(report.get("monitored_ips", [])),
        "web_alert_count": report.get("web_alert_count"),
        "non_web_alert_count": report.get("non_web_alert_count"),
        "precision": metrics.get("precision"),
        "recall": metrics.get("recall"),
        "f1_score": metrics.get("f1_score"),
        "tp": metrics.get("TP"),
        "fp": metrics.get("FP"),
        "fn": metrics.get("FN"),
        "tn": metrics.get("TN"),
        "entity_precision": entity_level.get("precision"),
        "entity_recall": entity_level.get("recall"),
        "entity_f1_score": entity_level.get("f1_score"),
        "event_precision": event_level.get("precision"),
        "event_recall": event_level.get("recall"),
        "event_f1_score": event_level.get("f1_score"),
        "response_blocked_precision": response_level.get("blocked_precision"),
        "response_monitored_precision": response_level.get("monitored_precision"),
        "response_ttd_avg_sec": (response_level.get("time_to_detect") or {}).get("avg_sec"),
        "response_ttb_avg_sec": (response_level.get("time_to_block") or {}).get("avg_sec"),
        "operational_findings_count": len(report.get("operational_findings", [])),
        "security_action_rejections_count": len(report.get("security_action_rejections", [])),
        "degraded_api_run": quality_flags.get("degraded_api_run"),
        "invalid_wazuh_online_simulation": quality_flags.get("invalid_wazuh_online_simulation"),
        "timestamp_mismatch": quality_flags.get("timestamp_mismatch"),
        "non_ip_action_entity_count": quality_flags.get("non_ip_action_entity_count"),
        "scientific_validity": quality_flags.get("scientific_validity"),
        "model": run_metadata.get("model") or run_metadata.get("image"),
        "thinking_level": run_metadata.get("thinking_level"),
        "config_fingerprint": run_metadata.get("config_fingerprint"),
        "api_total_requests": api.get("total_requests"),
        "api_retries": api.get("retries"),
        "api_server_errors": api.get("server_errors"),
        "api_timeout_errors": api.get("timeout_errors"),
        "api_retry_sleep_sec": api.get("retry_sleep_sec"),
    }


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Aggregate IDS/Wazuh benchmark and simulation reports")
    parser.add_argument("--ids-benchmark", default=os.path.join(RESULTS_DIR, "ids_benchmark_report.json"))
    parser.add_argument("--ids-simulation", default=os.path.join(RESULTS_DIR, "ids_simulation_report.json"))
    parser.add_argument("--wazuh-benchmark", default=os.path.join(RESULTS_DIR, "wazuh_benchmark_report.json"))
    parser.add_argument("--wazuh-simulation", default=os.path.join(RESULTS_DIR, "wazuh_simulation_report.json"))
    parser.add_argument("--out-dir", default=os.path.join(RESULTS_DIR, "aggregate"))
    args = parser.parse_args(argv)

    reports = {}
    for key, path in {
        "ids_benchmark": args.ids_benchmark,
        "ids_simulation": args.ids_simulation,
        "wazuh_benchmark": args.wazuh_benchmark,
        "wazuh_simulation": args.wazuh_simulation,
    }.items():
        if path and os.path.exists(path):
            reports[key] = load_json(path)
        elif path:
            print(f"Skipping missing report: {path}")

    os.makedirs(args.out_dir, exist_ok=True)
    summary_path = os.path.join(args.out_dir, "comparison_summary.json")
    csv_path = os.path.join(args.out_dir, "comparison_table.csv")

    summary = {name: summarize(report) for name, report in reports.items()}
    with open(summary_path, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2, ensure_ascii=False)

    with open(csv_path, "w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=[
                "name",
                "engine",
                "mode",
                "valid_run",
                "invalid_reason",
                "dataset_id",
                "window_mode",
                "window_value",
                "delivered_events",
                "suppressed_events_count",
                "suppressed_entity_count",
                "suppression_enabled",
                "suppression_mode",
                "suppression_applies_to",
                "block_duration_sec",
                "execution_time_sec",
                "speed_lines_per_sec",
                "replay_timing_mode",
                "replay_delays_enabled",
                "post_window_wait_sec",
                "final_drain_wait_sec",
                "final_drain_timeout_sec",
                "final_drain_reason",
                "final_drain_polls",
                "scheduled_replay_sleep_sec",
                "actual_replay_sleep_sec",
                "scheduled_post_window_wait_sec",
                "actual_post_window_wait_sec",
                "actual_final_drain_wait_sec",
                "total_wall_clock_sec",
                "blocked_count",
                "monitored_count",
                "web_alert_count",
                "non_web_alert_count",
                "precision",
                "recall",
                "f1_score",
                "tp",
                "fp",
                "fn",
                "tn",
                "entity_precision",
                "entity_recall",
                "entity_f1_score",
                "event_precision",
                "event_recall",
                "event_f1_score",
                "response_blocked_precision",
                "response_monitored_precision",
                "response_ttd_avg_sec",
                "response_ttb_avg_sec",
                "operational_findings_count",
                "security_action_rejections_count",
                "degraded_api_run",
                "invalid_wazuh_online_simulation",
                "timestamp_mismatch",
                "non_ip_action_entity_count",
                "scientific_validity",
                "model",
                "thinking_level",
                "config_fingerprint",
                "api_total_requests",
                "api_retries",
                "api_server_errors",
                "api_timeout_errors",
                "api_retry_sleep_sec",
            ],
        )
        writer.writeheader()
        for name, report in summary.items():
            row = {"name": name}
            row.update(report)
            writer.writerow(row)

    print(f"Saved aggregate summary to: {summary_path}")
    print(f"Saved aggregate table to: {csv_path}")


if __name__ == "__main__":
    main()


