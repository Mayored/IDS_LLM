"""Shared runtime for IDS benchmark and online simulation runners."""

from __future__ import annotations

import json
import os
import shutil
import time
import hashlib
from typing import Any

from ids import config

from comparison.metrics import (
    build_deterministic_filter_annotations,
    build_per_attack_timeline,
    build_quality_flags,
    compute_event_level_metrics,
    compute_ip_metrics,
    compute_response_level_metrics,
    ensure_manifest,
)
from ids.memory.historian import HistorianDB
from ids.preprocessing.log_processor import (
    STATE_FILE,
    compress_batch_with_drain3,
    extract_ips,
    reset_behavioral_state,
)
from comparison.replay import (
    SUPPRESSION_APPLIES_TO,
    SUPPRESSION_MODE,
    SuppressionPolicy,
    replay_stream,
)
from ids.agent.tools import (
    BLOCKED_ENTITIES,
    MONITORED_ENTITIES,
    clear_decision_timestamp,
    clear_response_policy,
    clear_tool_runtime_state,
    get_tool_runtime_report,
    init_tools,
    set_decision_timestamp,
    set_default_block_duration,
    set_response_policy,
)
from ids.agent.watchman import WatchmanAgent


def clear_ids_runtime_state() -> None:
    """Removes persisted IDS runtime state to guarantee fresh benchmark runs."""
    if os.path.exists(config.CHROMA_DB_DIR):
        shutil.rmtree(config.CHROMA_DB_DIR)
    if os.path.exists(STATE_FILE):
        os.remove(STATE_FILE)
    BLOCKED_ENTITIES.clear()
    MONITORED_ENTITIES.clear()
    clear_tool_runtime_state()
    clear_decision_timestamp()
    clear_response_policy()
    reset_behavioral_state()


def _ids_run_metadata(
    *,
    mode: str,
    window_mode: str,
    window_value: int,
    block_duration_sec: int,
) -> dict[str, Any]:
    tracked = {
        "model": config.MODEL_NAME,
        "thinking_level": config.THINKING_LEVEL,
        "temperature": config.TEMPERATURE,
        "api_timeout_ms": config.API_TIMEOUT,
        "max_api_retries": config.MAX_API_RETRIES,
        "rmp_limit": config.RMP_LIMIT,
        "batch_size": config.BATCH_SIZE,
        "default_block_duration_sec": config.DEFAULT_BLOCK_DURATION_SEC,
        "enforce_fixed_block_duration": getattr(config, "ENFORCE_FIXED_BLOCK_DURATION", False),
        "window_mode": window_mode,
        "window_value": window_value,
        "mode": mode,
        "block_duration_sec": block_duration_sec,
        "suppression_mode": SUPPRESSION_MODE,
        "suppression_applies_to": SUPPRESSION_APPLIES_TO,
    }
    prompt_hash = hashlib.sha256(
        config.SYSTEM_INSTRUCTION.encode("utf-8")
    ).hexdigest()
    fingerprint = hashlib.sha256(
        json.dumps(
            {**tracked, "system_instruction_sha256": prompt_hash},
            sort_keys=True,
            ensure_ascii=False,
        ).encode("utf-8")
    ).hexdigest()
    return {
        **tracked,
        "system_instruction_sha256": prompt_hash,
        "config_fingerprint": fingerprint,
    }


def _collect_ip_lines(lines: list[str]) -> dict[str, list[str]]:
    ip_lines: dict[str, list[str]] = {}
    for line in lines:
        for ip in extract_ips(line):
            ip_lines.setdefault(ip, []).append(line)
    return ip_lines


def run_ids_replay(
    *,
    manifest_path: str,
    log_path: str,
    truth_path: str,
    output_file: str,
    mode: str,
    window_mode: str,
    window_value: int,
    block_duration_sec: int,
    enable_suppression: bool,
    clear_state: bool = True,
) -> dict[str, Any]:
    """Runs the IDS over a manifest-backed replay stream."""
    if clear_state:
        clear_ids_runtime_state()

    manifest = ensure_manifest(
        manifest_path=manifest_path,
        log_path=log_path,
        truth_path=truth_path,
    )

    response_policy = SuppressionPolicy(
        enabled=enable_suppression,
        default_block_duration_sec=block_duration_sec,
        name=SUPPRESSION_MODE if enable_suppression else "disabled",
    )

    db = HistorianDB(db_dir=config.CHROMA_DB_DIR)
    init_tools(historian_db=db)
    set_response_policy(response_policy)
    set_default_block_duration(block_duration_sec)
    watchman = WatchmanAgent()

    window_timings = []
    start_time = time.time()

    for window in replay_stream(
        manifest,
        window_mode=window_mode,
        window_value=window_value,
        suppression_policy=response_policy,
    ):
        if not window.events:
            continue

        window_start = time.time()
        set_decision_timestamp(window.decision_ts)
        summary = compress_batch_with_drain3(window.lines)
        watchman.analyze(summary)

        ip_lines = _collect_ip_lines(window.lines)
        if ip_lines:
            db.add_raw_logs_batch(ip_lines)
            db.enforce_quota_batch(list(ip_lines.keys()))

        clear_decision_timestamp()
        window_timings.append(
            {
                "window_index": window.window_index,
                "event_count": len(window.events),
                "start_ts": window.start_ts.isoformat() if window.start_ts else None,
                "end_ts": window.end_ts.isoformat() if window.end_ts else None,
                "decision_ts": window.decision_ts.isoformat() if window.decision_ts else None,
                "processing_time_sec": round(time.time() - window_start, 4),
            }
        )

    execution_time = time.time() - start_time

    blocked_ips = set(BLOCKED_ENTITIES)
    monitored_ips = set(MONITORED_ENTITIES)
    detected_ips = blocked_ips | monitored_ips

    metric_summary = compute_ip_metrics(
        manifest,
        detected_ips=detected_ips,
        blocked_ips=blocked_ips,
        monitored_ips=monitored_ips,
    )
    detection_records = list(response_policy.monitor_events)
    detection_records.extend(
        {
            "entity_id": record["entity_id"],
            "decision_ts": record.get("block_start_ts"),
        }
        for record in response_policy.block_events
    )
    per_attack = build_per_attack_timeline(
        manifest,
        detection_records=detection_records,
        block_records=response_policy.block_events,
        suppressed_by_entity=response_policy.suppressed_by_entity,
    )
    event_level = compute_event_level_metrics(
        manifest,
        detected_ips=detected_ips,
        blocked_ips=blocked_ips,
        monitored_ips=monitored_ips,
    )
    response_level = compute_response_level_metrics(
        manifest,
        detected_ips=detected_ips,
        blocked_ips=blocked_ips,
        monitored_ips=monitored_ips,
        detection_records=detection_records,
        block_records=response_policy.block_events,
        suppressed_by_entity=response_policy.suppressed_by_entity,
    )
    tool_report = get_tool_runtime_report()
    api_instrumentation = watchman.resilient_client.to_metrics()
    rejected_entities = {
        item.get("entity_id")
        for item in tool_report["security_action_rejections"]
        if item.get("entity_id")
    }
    quality_flags = build_quality_flags(
        manifest,
        action_entities=detected_ips | rejected_entities,
        detection_records=detection_records,
        block_records=response_policy.block_events,
        api_instrumentation=api_instrumentation,
        mode=mode,
        engine="IDS Framework (4-Level Structural)",
        suppression_enabled=enable_suppression,
        online_response_supported=True,
    )

    report = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "engine": "IDS Framework (4-Level Structural)",
        "mode": mode,
        "valid_run": True,
        "dataset_id": manifest["dataset_id"],
        "manifest_path": os.path.abspath(manifest_path),
        "run_metadata": _ids_run_metadata(
            mode=mode,
            window_mode=window_mode,
            window_value=window_value,
            block_duration_sec=block_duration_sec,
        ),
        "window_mode": window_mode,
        "window_value": window_value,
        "block_duration_policy": {
            "default_duration_sec": block_duration_sec,
            "dynamic_duration_allowed": not getattr(config, "ENFORCE_FIXED_BLOCK_DURATION", False),
        },
        "suppression_policy": response_policy.name,
        "suppression_enabled": response_policy.enabled,
        "suppression_mode": SUPPRESSION_MODE if response_policy.enabled else "disabled",
        "suppression_applies_to": SUPPRESSION_APPLIES_TO,
        "block_duration_sec": block_duration_sec,
        "execution_time_sec": round(execution_time, 4),
        "speed_lines_per_sec": round(
            response_policy.delivered_events / execution_time, 2
        ) if execution_time > 0 else 0,
        "delivered_events": response_policy.delivered_events,
        "suppressed_events_count": response_policy.suppressed_events_count,
        "metrics": metric_summary["metrics"],
        "entity_level": metric_summary["entity_level"],
        "event_level": event_level,
        "response_level": response_level,
        "quality_flags": quality_flags,
        "api_instrumentation": api_instrumentation,
        "tool_instrumentation": tool_report["tool_instrumentation"],
        "operational_findings": tool_report["operational_findings"],
        "security_action_rejections": tool_report["security_action_rejections"],
        "deterministic_filter_annotations": build_deterministic_filter_annotations(manifest),
        "blocked_ips": sorted(blocked_ips),
        "monitored_ips": sorted(monitored_ips),
        "per_category": metric_summary["per_category"],
        "per_attack_ttd": per_attack,
        "response_policy_summary": response_policy.to_summary(),
        "window_timings": window_timings,
    }

    output_dir = os.path.dirname(os.path.abspath(output_file))
    if output_dir:
        os.makedirs(output_dir, exist_ok=True)
    with open(output_file, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)

    clear_decision_timestamp()
    clear_response_policy()
    return report


