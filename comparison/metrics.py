"""Shared helpers for benchmark/simulation runners."""

from __future__ import annotations

import os
import ipaddress
import re
from collections import Counter
from datetime import datetime
from statistics import median
from typing import Any

from comparison.manifest import build_manifest_from_existing, load_manifest


_IP_CANDIDATE_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_OPERATIONAL_MARKERS = (
    "app_bug",
    "[app_bug]",
    "frontend",
    "{{basketitem.id}}",
    "%7b%7bbasketitem.id%7d%7d",
    "apple-touch-icon",
    "favicon",
    "missing asset",
    "seo",
    "unicode",
    "utf-8",
    "googlebot",
    "yandexbot",
    "bingbot",
    "ahrefsbot",
    "mj12bot",
    "uptimerobot",
    "pingdom",
    "легітим",
)
_BOT_MARKERS = (
    "googlebot",
    "yandexbot",
    "bingbot",
    "ahrefsbot",
    "mj12bot",
    "uptimerobot",
    "pingdom",
    "applebot",
)


def _parse_iso_datetime(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


def is_valid_ip_entity(entity_id: str | None) -> bool:
    """Return True only when an entity id is exactly one valid IP address."""
    if not entity_id or not isinstance(entity_id, str):
        return False
    value = entity_id.strip()
    if not value:
        return False
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return value == entity_id.strip()


def extract_ip_entities(value: str | None) -> list[str]:
    """Extract valid IP addresses from a free-form entity string."""
    if not value:
        return []
    found: list[str] = []
    seen = set()
    for candidate in _IP_CANDIDATE_RE.findall(str(value)):
        try:
            ipaddress.ip_address(candidate)
        except ValueError:
            continue
        if candidate not in seen:
            seen.add(candidate)
            found.append(candidate)
    return found


def filter_valid_ip_entities(values: set[str] | list[str] | tuple[str, ...]) -> set[str]:
    return {value.strip() for value in values if is_valid_ip_entity(value)}


def is_operational_finding(entity_id: str | None, description: str | None) -> bool:
    """Classify non-intrusion findings that should not count as IDS detections."""
    text = f"{entity_id or ''} {description or ''}".lower()
    if any(marker in text for marker in _OPERATIONAL_MARKERS):
        return True
    if entity_id and not is_valid_ip_entity(entity_id) and not extract_ip_entities(entity_id):
        return True
    return False


def _rates(tp: int, fp: int, fn: int, tn: int) -> dict[str, Any]:
    total = tp + fp + fn + tn
    accuracy = (tp + tn) / total if total else 0
    precision = tp / (tp + fp) if (tp + fp) else 0
    recall = tp / (tp + fn) if (tp + fn) else 0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0
    return {
        "TP": tp,
        "FP": fp,
        "FN": fn,
        "TN": tn,
        "accuracy": round(accuracy, 4),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
    }


def ensure_manifest(
    *,
    manifest_path: str,
    log_path: str,
    truth_path: str,
    seed: int | None = None,
) -> dict[str, Any]:
    """Loads an existing manifest or builds one from current dataset artifacts."""
    if os.path.exists(manifest_path):
        return load_manifest(manifest_path)
    return build_manifest_from_existing(log_path, truth_path, manifest_path, seed=seed)


def compute_ip_metrics(
    manifest: dict[str, Any],
    *,
    detected_ips: set[str],
    blocked_ips: set[str],
    monitored_ips: set[str],
) -> dict[str, Any]:
    """Compute IP-level metrics and per-category detection stats from a dataset manifest."""
    attack_instances = manifest.get("attack_instances", [])
    injected_ips = {item["entity_id"] for item in attack_instances}
    all_ips = {item["ip"] for item in manifest.get("event_index", [])}
    normal_ips = all_ips - injected_ips
    detected_ips = filter_valid_ip_entities(detected_ips)
    blocked_ips = filter_valid_ip_entities(blocked_ips)
    monitored_ips = filter_valid_ip_entities(monitored_ips)

    tp = len(detected_ips & injected_ips)
    fp = len(detected_ips & normal_ips)
    fn = len(injected_ips - detected_ips)
    tn = len(normal_ips - detected_ips)

    categories: dict[str, dict[str, Any]] = {}
    for item in attack_instances:
        category = item.get("category", "unknown")
        entry = categories.setdefault(
            category,
            {
                "label": item.get("label", category),
                "total": 0,
                "detected": 0,
                "blocked": 0,
                "monitored": 0,
                "missed": 0,
            },
        )
        entity_id = item["entity_id"]
        entry["total"] += 1
        if entity_id in detected_ips:
            entry["detected"] += 1
        if entity_id in blocked_ips:
            entry["blocked"] += 1
        if entity_id in monitored_ips:
            entry["monitored"] += 1

    for entry in categories.values():
        entry["missed"] = entry["total"] - entry["detected"]
        entry["rate"] = round(entry["detected"] / entry["total"], 4) if entry["total"] else 0

    return {
        "metrics": _rates(tp, fp, fn, tn),
        "entity_level": _rates(tp, fp, fn, tn),
        "injected_ips": sorted(injected_ips),
        "normal_ips": sorted(normal_ips),
        "per_category": dict(sorted(categories.items())),
    }


def compute_event_level_metrics(
    manifest: dict[str, Any],
    *,
    detected_ips: set[str],
    blocked_ips: set[str],
    monitored_ips: set[str],
) -> dict[str, Any]:
    """Compute log-event-level metrics from manifest malicious/benign labels."""
    detected_ips = filter_valid_ip_entities(detected_ips)
    blocked_ips = filter_valid_ip_entities(blocked_ips)
    monitored_ips = filter_valid_ip_entities(monitored_ips)

    tp = fp = fn = tn = 0
    blocked_tp = blocked_fp = monitored_tp = monitored_fp = 0
    role_counts: Counter[str] = Counter()

    for event in manifest.get("event_index", []):
        ip = event.get("ip")
        actual = bool(event.get("is_attack_event"))
        predicted = ip in detected_ips
        if actual and predicted:
            tp += 1
        elif not actual and predicted:
            fp += 1
        elif actual and not predicted:
            fn += 1
        else:
            tn += 1

        if ip in blocked_ips:
            if actual:
                blocked_tp += 1
            else:
                blocked_fp += 1
        if ip in monitored_ips:
            if actual:
                monitored_tp += 1
            else:
                monitored_fp += 1

        role_counts[str(event.get("event_role", "unknown"))] += 1

    result = _rates(tp, fp, fn, tn)
    result.update(
        {
            "blocked_event_tp": blocked_tp,
            "blocked_event_fp": blocked_fp,
            "monitored_event_tp": monitored_tp,
            "monitored_event_fp": monitored_fp,
            "event_role_counts": dict(sorted(role_counts.items())),
        }
    )
    return result


def _summarize_seconds(values: list[float]) -> dict[str, Any]:
    clean = [value for value in values if value is not None]
    if not clean:
        return {
            "count": 0,
            "min_sec": None,
            "median_sec": None,
            "avg_sec": None,
            "max_sec": None,
        }
    return {
        "count": len(clean),
        "min_sec": round(min(clean), 3),
        "median_sec": round(median(clean), 3),
        "avg_sec": round(sum(clean) / len(clean), 3),
        "max_sec": round(max(clean), 3),
    }


def compute_response_level_metrics(
    manifest: dict[str, Any],
    *,
    detected_ips: set[str],
    blocked_ips: set[str],
    monitored_ips: set[str],
    detection_records: list[dict[str, Any]],
    block_records: list[dict[str, Any]],
    suppressed_by_entity: dict[str, int] | None = None,
) -> dict[str, Any]:
    """Compute response-action metrics independently from entity detection metrics."""
    injected_ips = {item["entity_id"] for item in manifest.get("attack_instances", [])}
    valid_blocked = filter_valid_ip_entities(blocked_ips)
    valid_monitored = filter_valid_ip_entities(monitored_ips)
    valid_detected = filter_valid_ip_entities(detected_ips)

    blocked_tp = len(valid_blocked & injected_ips)
    blocked_fp = len(valid_blocked - injected_ips)
    monitored_tp = len(valid_monitored & injected_ips)
    monitored_fp = len(valid_monitored - injected_ips)
    detected_tp = len(valid_detected & injected_ips)

    per_attack = build_per_attack_timeline(
        manifest,
        detection_records=detection_records,
        block_records=block_records,
        suppressed_by_entity=suppressed_by_entity,
    )
    ttd_values = [
        value["time_to_detect_sec"]
        for value in per_attack.values()
        if value.get("time_to_detect_sec") is not None
    ]
    ttb_values = [
        value["time_to_block_sec"]
        for value in per_attack.values()
        if value.get("time_to_block_sec") is not None
    ]

    suppressed_by_entity = suppressed_by_entity or {}
    suppressed_attack_events = sum(
        count for ip, count in suppressed_by_entity.items() if ip in injected_ips
    )
    suppressed_normal_events = sum(
        count for ip, count in suppressed_by_entity.items() if ip not in injected_ips
    )

    return {
        "detected_attack_entities": detected_tp,
        "blocked_attack_entities": blocked_tp,
        "blocked_normal_entities": blocked_fp,
        "monitored_attack_entities": monitored_tp,
        "monitored_normal_entities": monitored_fp,
        "blocked_precision": round(blocked_tp / (blocked_tp + blocked_fp), 4)
        if (blocked_tp + blocked_fp)
        else 0,
        "monitored_precision": round(monitored_tp / (monitored_tp + monitored_fp), 4)
        if (monitored_tp + monitored_fp)
        else 0,
        "time_to_detect": _summarize_seconds(ttd_values),
        "time_to_block": _summarize_seconds(ttb_values),
        "suppressed_events_count": sum(suppressed_by_entity.values()),
        "suppressed_attack_events": suppressed_attack_events,
        "suppressed_normal_events": suppressed_normal_events,
    }


def dataset_time_bounds(manifest: dict[str, Any]) -> dict[str, Any]:
    timestamps = []
    for item in manifest.get("event_index", []):
        parsed = _parse_iso_datetime(item.get("timestamp"))
        if parsed:
            timestamps.append(parsed)
    if not timestamps:
        return {"start_ts": None, "end_ts": None, "duration_sec": None}
    start = min(timestamps)
    end = max(timestamps)
    return {
        "start_ts": start.isoformat(),
        "end_ts": end.isoformat(),
        "duration_sec": round((end - start).total_seconds(), 3),
    }


def build_quality_flags(
    manifest: dict[str, Any],
    *,
    action_entities: set[str],
    detection_records: list[dict[str, Any]],
    block_records: list[dict[str, Any]],
    api_instrumentation: dict[str, Any] | None = None,
    mode: str | None = None,
    engine: str | None = None,
    suppression_enabled: bool = False,
    online_response_supported: bool = True,
) -> dict[str, Any]:
    """Build explicit data-quality flags for scientific report filtering."""
    bounds = dataset_time_bounds(manifest)
    duration = bounds.get("duration_sec")
    non_ip_entities = sorted(
        str(entity)
        for entity in action_entities
        if entity is not None and not is_valid_ip_entity(str(entity))
    )

    per_attack = build_per_attack_timeline(
        manifest,
        detection_records=detection_records,
        block_records=block_records,
    )
    bad_ttd = []
    if duration is not None:
        for attack_id, item in per_attack.items():
            ttd = item.get("time_to_detect_sec")
            ttb = item.get("time_to_block_sec")
            if ttd is not None and (ttd < -1 or ttd > duration + 1):
                bad_ttd.append({"attack_id": attack_id, "time_to_detect_sec": ttd})
            if ttb is not None and (ttb < -1 or ttb > duration + 1):
                bad_ttd.append({"attack_id": attack_id, "time_to_block_sec": ttb})

    api = api_instrumentation or {}
    degraded_api_run = bool(api.get("degraded")) or any(
        int(api.get(key, 0) or 0) > 0
        for key in ("server_errors", "timeout_errors", "terminal_errors")
    )
    invalid_wazuh_online = (
        "wazuh" in str(engine or "").lower()
        and mode == "simulation"
        and suppression_enabled
        and not online_response_supported
    )

    warnings = []
    if non_ip_entities:
        warnings.append("non_ip_action_entities_present")
    if bad_ttd:
        warnings.append("timestamp_mismatch")
    if degraded_api_run:
        warnings.append("degraded_api_run")
    if invalid_wazuh_online:
        warnings.append("invalid_wazuh_online_simulation")

    return {
        "dataset_time_bounds": bounds,
        "degraded_api_run": degraded_api_run,
        "invalid_wazuh_online_simulation": invalid_wazuh_online,
        "online_response_supported": online_response_supported,
        "non_ip_action_entities": non_ip_entities,
        "non_ip_action_entity_count": len(non_ip_entities),
        "timestamp_mismatch": bool(bad_ttd),
        "timestamp_mismatch_samples": bad_ttd[:10],
        "warnings": warnings,
        "scientific_validity": "diagnostic" if warnings else "clean",
    }


def build_deterministic_filter_annotations(manifest: dict[str, Any]) -> dict[str, Any]:
    """Annotate known benign/operational traffic families without mutating replay input."""
    path = manifest.get("dataset_path")
    annotations: dict[str, dict[str, Any]] = {
        "verified_bots": {"event_count": 0, "ips": set()},
        "icon_404": {"event_count": 0, "ips": set()},
        "frontend_template_leak": {"event_count": 0, "ips": set()},
        "unicode_url": {"event_count": 0, "ips": set()},
    }
    if not path or not os.path.exists(path):
        return {
            key: {"event_count": 0, "unique_ip_count": 0, "sample_ips": []}
            for key in annotations
        }

    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            lower = line.lower()
            ip = line.split(" ", 1)[0] if line.strip() else ""
            if any(marker in lower for marker in _BOT_MARKERS):
                annotations["verified_bots"]["event_count"] += 1
                annotations["verified_bots"]["ips"].add(ip)
            if ("apple-touch-icon" in lower or "favicon.ico" in lower) and " 404 " in lower:
                annotations["icon_404"]["event_count"] += 1
                annotations["icon_404"]["ips"].add(ip)
            if "{{basketitem.id}}" in lower or "%7b%7bbasketitem.id%7d%7d" in lower:
                annotations["frontend_template_leak"]["event_count"] += 1
                annotations["frontend_template_leak"]["ips"].add(ip)
            if "%d8%" in lower or "%d9%" in lower:
                annotations["unicode_url"]["event_count"] += 1
                annotations["unicode_url"]["ips"].add(ip)

    return {
        key: {
            "event_count": value["event_count"],
            "unique_ip_count": len(value["ips"]),
            "sample_ips": sorted(value["ips"])[:12],
        }
        for key, value in annotations.items()
    }


def build_per_attack_timeline(
    manifest: dict[str, Any],
    *,
    detection_records: list[dict[str, Any]],
    block_records: list[dict[str, Any]],
    suppressed_by_entity: dict[str, int] | None = None,
) -> dict[str, dict[str, Any]]:
    """Build per-attack detection/block timeline keyed by attack_id."""
    suppressed_by_entity = suppressed_by_entity or {}

    first_detection: dict[str, str] = {}
    first_detection_dt: dict[str, datetime] = {}
    for record in detection_records:
        entity = record["entity_id"]
        ts = record.get("decision_ts")
        dt = _parse_iso_datetime(ts)
        if not ts or not dt:
            continue
        if entity not in first_detection_dt or dt < first_detection_dt[entity]:
            first_detection_dt[entity] = dt
            first_detection[entity] = ts

    first_block: dict[str, dict[str, Any]] = {}
    first_block_dt: dict[str, datetime] = {}
    for record in block_records:
        entity = record["entity_id"]
        ts = record.get("block_start_ts")
        dt = _parse_iso_datetime(ts)
        if not ts or not dt:
            continue
        if entity not in first_block_dt or dt < first_block_dt[entity]:
            first_block_dt[entity] = dt
            first_block[entity] = record

    timeline = {}
    for attack in manifest.get("attack_instances", []):
        entity = attack["entity_id"]
        attack_id = attack["attack_id"]
        first_ts = attack.get("first_timestamp")
        det_ts = first_detection.get(entity)
        block_info = first_block.get(entity)
        ttd_sec = None
        if first_ts and det_ts:
            try:
                ttd_sec = round(
                    (
                        datetime.fromisoformat(det_ts) - datetime.fromisoformat(first_ts)
                    ).total_seconds(),
                    3,
                )
            except ValueError:
                ttd_sec = None

        timeline[attack_id] = {
            "attack_id": attack_id,
            "entity_id": entity,
            "category": attack.get("category"),
            "label": attack.get("label"),
            "first_attack_ts": first_ts,
            "first_detection_ts": det_ts,
            "time_to_detect_sec": ttd_sec,
            "block_start_ts": block_info.get("block_start_ts") if block_info else None,
            "block_end_ts": block_info.get("block_end_ts") if block_info else None,
            "time_to_block_sec": None,
            "events_suppressed_after_block": suppressed_by_entity.get(entity, 0),
            "detected": det_ts is not None,
            "blocked": block_info is not None,
        }
        block_start = block_info.get("block_start_ts") if block_info else None
        if first_ts and block_start:
            try:
                timeline[attack_id]["time_to_block_sec"] = round(
                    (
                        datetime.fromisoformat(block_start)
                        - datetime.fromisoformat(first_ts)
                    ).total_seconds(),
                    3,
                )
            except ValueError:
                timeline[attack_id]["time_to_block_sec"] = None

    return dict(sorted(timeline.items()))


