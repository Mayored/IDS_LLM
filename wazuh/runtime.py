"""Shared runtime for Wazuh benchmark and online simulation runners."""

from __future__ import annotations

from collections import Counter
import hashlib
import ipaddress
import json
import os
import subprocess
import sys
import time
from datetime import datetime, timedelta
from typing import Any, Callable, Iterable

from comparison.metrics import (
    build_deterministic_filter_annotations,
    build_per_attack_timeline,
    build_quality_flags,
    compute_event_level_metrics,
    compute_ip_metrics,
    compute_response_level_metrics,
    ensure_manifest,
)
from comparison.replay import (
    SUPPRESSION_APPLIES_TO,
    SUPPRESSION_MODE,
    SuppressionPolicy,
    replay_stream,
)

if sys.platform == "win32":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")


WAZUH_IMAGE = "wazuh/wazuh-manager:4.7.3"
CONTAINER_MONITORED_LOG = "/tmp/wazuh_monitored.log"
CONTAINER_ALERTS_JSON = "/var/ossec/logs/alerts/alerts.json"
CONTAINER_RESPONSE_EVENTS = "/var/ossec/logs/thesis-response-events.jsonl"
CANARY_IP = "203.0.113.250"
CANARY_LINE = (
    f'{CANARY_IP} - - [22/Jan/2019:03:56:00 +0330] '
    '"GET /product/category?id=1%20union%20select%20username,password%20from%20users HTTP/1.1" '
    '404 123 "-" "sqlmap/1.7.2#stable (https://sqlmap.org)" "-"'
)
HARNESS_START = "<!-- thesis-wazuh-benchmark-harness:start -->"
HARNESS_END = "<!-- thesis-wazuh-benchmark-harness:end -->"
ProgressCallback = Callable[[str, dict[str, Any]], None]


def _emit_progress(
    progress_callback: ProgressCallback | None,
    event: str,
    **payload: Any,
) -> None:
    if progress_callback is None:
        return
    try:
        progress_callback(event, payload)
    except Exception:
        return


def run_cmd(cmd: list[str], *, check: bool = True, input_text: str | None = None) -> str:
    try:
        result = subprocess.run(
            cmd,
            check=check,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            input=input_text,
        )
        return result.stdout.strip()
    except subprocess.CalledProcessError as exc:
        if check:
            raise RuntimeError(
                f"Command failed: {' '.join(cmd)}\nSTDERR: {exc.stderr}"
            ) from exc
        return ""


def parse_apache_time(line: str) -> datetime | None:
    try:
        ts_str = line.split("[", 1)[1].split("]", 1)[0]
        return datetime.strptime(ts_str, "%d/%b/%Y:%H:%M:%S %z")
    except (IndexError, ValueError):
        return None


def parse_wazuh_timestamp(value: str | None) -> datetime | None:
    if not value:
        return None
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z"):
        try:
            return datetime.strptime(value, fmt)
        except ValueError:
            continue
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


def _validate_ip(candidate: str | None) -> str | None:
    if not candidate:
        return None
    try:
        ipaddress.ip_address(candidate)
    except ValueError:
        return None
    return candidate


def extract_ip_from_alert(alert: dict[str, Any]) -> str | None:
    """Extract a real source IP from a Wazuh alert without accepting service tokens."""
    data = alert.get("data", {})
    if isinstance(data, dict):
        validated = _validate_ip(data.get("srcip"))
        if validated:
            return validated

    full_log = alert.get("full_log", "")
    if isinstance(full_log, str) and full_log:
        first_token = full_log.split(" ", 1)[0]
        validated = _validate_ip(first_token)
        if validated:
            return validated
    return None


def _rule_level(alert: dict[str, Any]) -> int:
    try:
        return int(alert.get("rule", {}).get("level", 0))
    except (TypeError, ValueError):
        return 0


def _rule_id(alert: dict[str, Any]) -> str:
    value = alert.get("rule", {}).get("id", "unknown")
    return str(value if value is not None else "unknown")


def is_web_alert(alert: dict[str, Any]) -> bool:
    """Return true only for alerts generated from the thesis monitored web log."""
    location = str(alert.get("location", ""))
    if CONTAINER_MONITORED_LOG not in location:
        return False
    return extract_ip_from_alert(alert) is not None


def _counter_dict(counter: Counter[Any]) -> dict[str, int]:
    def sort_key(item: tuple[Any, int]) -> tuple[int, str]:
        key = str(item[0])
        return (int(key), key) if key.isdigit() else (10**9, key)

    return {str(key): value for key, value in sorted(counter.items(), key=sort_key)}


def _alert_sample(alert: dict[str, Any]) -> dict[str, Any]:
    rule = alert.get("rule", {})
    decoder = alert.get("decoder", {})
    return {
        "timestamp": alert.get("timestamp"),
        "location": alert.get("location"),
        "decoder": decoder.get("name") if isinstance(decoder, dict) else None,
        "rule_id": rule.get("id"),
        "rule_level": rule.get("level"),
        "rule_description": rule.get("description"),
        "full_log_preview": str(alert.get("full_log", ""))[:240],
    }


def classify_wazuh_alerts(
    alerts: Iterable[dict[str, Any]],
    *,
    block_level_threshold: int,
) -> dict[str, Any]:
    """Classify Wazuh alerts using only default-rule web alerts from the monitored file."""
    alerts_by_ip: dict[str, dict[str, Any]] = {}
    severity_counts: Counter[int] = Counter()
    web_rule_counts: Counter[str] = Counter()
    non_web_locations: Counter[str] = Counter()
    non_web_rules: Counter[str] = Counter()
    non_web_decoders: Counter[str] = Counter()
    non_web_samples: list[dict[str, Any]] = []
    web_alert_count = 0
    non_web_alert_count = 0

    for alert in alerts:
        if not is_web_alert(alert):
            non_web_alert_count += 1
            non_web_locations[str(alert.get("location", "unknown"))] += 1
            non_web_rules[_rule_id(alert)] += 1
            decoder = alert.get("decoder", {})
            decoder_name = decoder.get("name") if isinstance(decoder, dict) else "unknown"
            non_web_decoders[str(decoder_name or "unknown")] += 1
            if len(non_web_samples) < 8:
                non_web_samples.append(_alert_sample(alert))
            continue

        ip = extract_ip_from_alert(alert)
        if not ip:
            continue

        web_alert_count += 1
        level = _rule_level(alert)
        rule_id = _rule_id(alert)
        severity_counts[level] += 1
        web_rule_counts[rule_id] += 1

        wall_ts = parse_wazuh_timestamp(alert.get("timestamp"))
        logical_ts = parse_apache_time(str(alert.get("full_log", ""))) or wall_ts
        entry = alerts_by_ip.setdefault(
            ip,
            {
                "first_detection_ts": None,
                "first_detection_wall_ts": None,
                "_first_detection_dt": None,
                "first_block_ts": None,
                "first_block_wall_ts": None,
                "_first_block_dt": None,
                "alert_count": 0,
                "rule_ids": set(),
                "max_level": 0,
            },
        )
        if logical_ts and (
            entry["_first_detection_dt"] is None
            or logical_ts < entry["_first_detection_dt"]
        ):
            entry["_first_detection_dt"] = logical_ts
            entry["first_detection_ts"] = logical_ts.isoformat()
            entry["first_detection_wall_ts"] = wall_ts.isoformat() if wall_ts else None
        if level >= block_level_threshold:
            if logical_ts and (
                entry["_first_block_dt"] is None
                or logical_ts < entry["_first_block_dt"]
            ):
                entry["_first_block_dt"] = logical_ts
                entry["first_block_ts"] = logical_ts.isoformat()
                entry["first_block_wall_ts"] = wall_ts.isoformat() if wall_ts else None
        entry["alert_count"] += 1
        entry["rule_ids"].add(rule_id)
        entry["max_level"] = max(entry["max_level"], level)

    for entry in alerts_by_ip.values():
        entry["rule_ids"] = sorted(entry["rule_ids"])
        entry.pop("_first_detection_dt", None)
        entry.pop("_first_block_dt", None)

    blocked_ips = {
        ip for ip, info in alerts_by_ip.items()
        if int(info.get("max_level", 0)) >= block_level_threshold
    }
    detected_ips = set(alerts_by_ip)
    monitored_ips = detected_ips - blocked_ips

    return {
        "alerts_by_ip": dict(sorted(alerts_by_ip.items())),
        "web_alert_count": web_alert_count,
        "non_web_alert_count": non_web_alert_count,
        "blocked_ips": blocked_ips,
        "monitored_ips": monitored_ips,
        "rule_severity_distribution": _counter_dict(severity_counts),
        "wazuh_diagnostics": {
            "web_rule_counts": _counter_dict(web_rule_counts),
            "non_web_locations": _counter_dict(non_web_locations),
            "non_web_rule_counts": _counter_dict(non_web_rules),
            "non_web_decoders": _counter_dict(non_web_decoders),
            "non_web_samples": non_web_samples,
        },
    }


def check_docker() -> None:
    run_cmd(["docker", "info"])


def _wait_for_wazuh(
    container_name: str,
    *,
    timeout_sec: int = 90,
    progress_callback: ProgressCallback | None = None,
    context: str = "startup",
) -> None:
    started = time.time()
    deadline = time.time() + timeout_sec
    while time.time() < deadline:
        elapsed = time.time() - started
        _emit_progress(
            progress_callback,
            "wazuh_wait",
            context=context,
            elapsed_sec=round(elapsed, 1),
            timeout_sec=timeout_sec,
            container_name=container_name,
        )
        status = run_cmd(
            [
                "docker",
                "exec",
                container_name,
                "sh",
                "-c",
                (
                    "pgrep -f 'wazuh-analysisd|ossec-analysisd' >/dev/null "
                    "&& pgrep -f 'wazuh-logcollector|ossec-logcollector' >/dev/null "
                    "&& echo running || true"
                ),
            ],
            check=False,
        )
        if "running" in status:
            _emit_progress(
                progress_callback,
                "wazuh_ready",
                context=context,
                elapsed_sec=round(time.time() - started, 1),
                container_name=container_name,
            )
            return
        time.sleep(3)
    raise RuntimeError("Wazuh manager did not start in time")


def _clear_container_runtime_files(container_name: str) -> None:
    run_cmd(
        [
            "docker",
            "exec",
            container_name,
            "sh",
            "-c",
            (
                f"mkdir -p /var/ossec/logs/alerts; "
                f"touch {CONTAINER_MONITORED_LOG} {CONTAINER_RESPONSE_EVENTS}; "
                f"chmod 0644 {CONTAINER_MONITORED_LOG}; "
                f": > {CONTAINER_MONITORED_LOG}; "
                f": > {CONTAINER_ALERTS_JSON} 2>/dev/null || true; "
                f": > {CONTAINER_RESPONSE_EVENTS} 2>/dev/null || true"
            ),
        ],
        check=False,
    )


def setup_wazuh_container(
    container_name: str,
    host_monitored_log: str | None = None,
    *,
    progress_callback: ProgressCallback | None = None,
) -> None:
    """Start Wazuh with a container-owned monitored log file."""
    del host_monitored_log  # Kept for runner CLI compatibility.

    _emit_progress(progress_callback, "setup_start", container_name=container_name, image=WAZUH_IMAGE)
    _emit_progress(progress_callback, "container_remove", container_name=container_name)
    run_cmd(["docker", "rm", "-f", container_name], check=False)
    _emit_progress(progress_callback, "container_start", container_name=container_name, image=WAZUH_IMAGE)
    run_cmd(["docker", "run", "-d", "--name", container_name, WAZUH_IMAGE])
    _wait_for_wazuh(container_name, progress_callback=progress_callback, context="startup")
    _emit_progress(progress_callback, "runtime_files_clear", container_name=container_name)
    _clear_container_runtime_files(container_name)
    _emit_progress(progress_callback, "setup_done", container_name=container_name)


def _write_container_file(container_name: str, path: str, content: str) -> None:
    run_cmd(
        ["docker", "exec", "-i", container_name, "sh", "-c", f"cat > {path}"],
        input_text=content,
    )


def _insert_ossec_config_block(container_name: str, config_block: str) -> None:
    insert_script = """
set -eu
conf=/var/ossec/etc/ossec.conf
snippet=/tmp/thesis-wazuh-harness.xml
cat > "$snippet"
tmp="$(mktemp)"
awk -v snippet="$snippet" '
  /<!-- thesis-wazuh-benchmark-harness:start -->/ { skipping=1; next }
  /<!-- thesis-wazuh-benchmark-harness:end -->/ { skipping=0; next }
  skipping { next }
  inserted == 0 && /<\\/ossec_config>/ {
    while ((getline line < snippet) > 0) print line
    close(snippet)
    inserted=1
  }
  { print }
  END { if (inserted != 1) exit 42 }
' "$conf" > "$tmp"
cat "$tmp" > "$conf"
rm -f "$tmp" "$snippet"
"""
    run_cmd(
        ["docker", "exec", "-i", container_name, "sh", "-c", insert_script],
        input_text=config_block,
    )


def _restart_wazuh(
    container_name: str,
    *,
    progress_callback: ProgressCallback | None = None,
) -> None:
    last_error: Exception | None = None
    for attempt in range(3):
        try:
            _emit_progress(
                progress_callback,
                "wazuh_restart",
                container_name=container_name,
                attempt=attempt + 1,
                max_attempts=3,
            )
            if attempt == 0:
                run_cmd(["docker", "exec", container_name, "/var/ossec/bin/wazuh-control", "restart"])
            else:
                run_cmd(["docker", "exec", container_name, "/var/ossec/bin/wazuh-control", "stop"], check=False)
                time.sleep(5)
                run_cmd(["docker", "exec", container_name, "/var/ossec/bin/wazuh-control", "start"])
            _wait_for_wazuh(
                container_name,
                progress_callback=progress_callback,
                context="restart",
            )
            time.sleep(3)
            _emit_progress(progress_callback, "wazuh_restart_done", container_name=container_name)
            return
        except RuntimeError as exc:
            last_error = exc
            _emit_progress(
                progress_callback,
                "wazuh_restart_retry",
                container_name=container_name,
                attempt=attempt + 1,
                error=str(exc),
            )
            time.sleep(6)

    status = run_cmd(
        ["docker", "exec", container_name, "/var/ossec/bin/wazuh-control", "status"],
        check=False,
    )
    raise RuntimeError(f"Wazuh restart failed after retries. Last error: {last_error}\nStatus:\n{status}")


def configure_wazuh(
    *,
    container_name: str,
    block_level_threshold: int,
    block_duration_sec: int,
    progress_callback: ProgressCallback | None = None,
) -> None:
    custom_script = """#!/bin/sh
LOG_FILE="/var/ossec/logs/thesis-response-events.jsonl"
PAYLOAD="$(cat)"
printf '%s\\n' "$PAYLOAD" >> "$LOG_FILE"
exit 0
"""

    config_block = f"""
{HARNESS_START}
  <localfile>
    <log_format>apache</log_format>
    <location>{CONTAINER_MONITORED_LOG}</location>
    <only-future-events>yes</only-future-events>
  </localfile>
  <alerts>
    <log_alert_level>1</log_alert_level>
  </alerts>
  <command>
    <name>thesis-block</name>
    <executable>thesis-block.sh</executable>
    <timeout_allowed>yes</timeout_allowed>
  </command>
  <active-response>
    <disabled>no</disabled>
    <command>thesis-block</command>
    <location>server</location>
    <level>{block_level_threshold}</level>
    <timeout>{block_duration_sec}</timeout>
  </active-response>
{HARNESS_END}
""".strip()

    _emit_progress(
        progress_callback,
        "configure_start",
        container_name=container_name,
        block_level_threshold=block_level_threshold,
        block_duration_sec=block_duration_sec,
    )
    _write_container_file(
        container_name,
        "/var/ossec/active-response/bin/thesis-block.sh",
        custom_script,
    )
    run_cmd(
        [
            "docker",
            "exec",
            container_name,
            "chmod",
            "750",
            "/var/ossec/active-response/bin/thesis-block.sh",
        ]
    )
    _emit_progress(progress_callback, "configure_ossec", container_name=container_name)
    _insert_ossec_config_block(container_name, config_block)
    _clear_container_runtime_files(container_name)
    _restart_wazuh(container_name, progress_callback=progress_callback)
    _clear_container_runtime_files(container_name)
    _emit_progress(progress_callback, "configure_done", container_name=container_name)


def _copy_container_file(container_name: str, source_path: str, target_path: str) -> bool:
    if os.path.exists(target_path):
        os.remove(target_path)
    run_cmd(["docker", "cp", f"{container_name}:{source_path}", target_path], check=False)
    return os.path.exists(target_path)


def _read_json_alert_lines(path: str) -> tuple[list[dict[str, Any]], int]:
    alerts: list[dict[str, Any]] = []
    malformed = 0
    if not os.path.exists(path):
        return alerts, malformed

    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                payload = json.loads(line)
            except json.JSONDecodeError:
                malformed += 1
                continue
            if isinstance(payload, dict):
                alerts.append(payload)
    return alerts, malformed


def _parse_alerts(
    *,
    container_name: str,
    scratch_path: str,
    block_level_threshold: int,
) -> dict[str, Any]:
    copied = _copy_container_file(container_name, CONTAINER_ALERTS_JSON, scratch_path)
    alerts, malformed = _read_json_alert_lines(scratch_path) if copied else ([], 0)
    summary = classify_wazuh_alerts(alerts, block_level_threshold=block_level_threshold)
    summary["wazuh_diagnostics"].update(
        {
            "alert_file_copied": copied,
            "all_alert_count": len(alerts),
            "malformed_alert_count": malformed,
        }
    )
    return summary


def _alert_drain_key(summary: dict[str, Any]) -> tuple[int, int, int, int]:
    diagnostics = summary.get("wazuh_diagnostics", {})
    return (
        int(summary.get("web_alert_count", 0)),
        int(diagnostics.get("all_alert_count", 0)),
        len(summary.get("blocked_ips", [])),
        len(summary.get("monitored_ips", [])),
    )


def _wait_for_final_alert_drain(
    *,
    container_name: str,
    scratch_path: str,
    block_level_threshold: int,
    min_wait_sec: float,
    timeout_sec: float,
    poll_sec: float,
    stable_polls: int,
    progress_callback: ProgressCallback | None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    started = time.time()
    deadline = started + max(min_wait_sec, timeout_sec)
    min_deadline = started + min_wait_sec
    last_key: tuple[int, int, int, int] | None = None
    stable_count = 0
    polls = 0
    parse_elapsed = 0.0
    reason = "timeout"
    summary = classify_wazuh_alerts([], block_level_threshold=block_level_threshold)

    while True:
        now = time.time()
        if now < min_deadline:
            time.sleep(min(poll_sec, min_deadline - now))
        elif polls > 0:
            time.sleep(min(poll_sec, max(0.0, deadline - now)))

        parse_started = time.time()
        summary = _parse_alerts(
            container_name=container_name,
            scratch_path=scratch_path,
            block_level_threshold=block_level_threshold,
        )
        parse_elapsed += time.time() - parse_started
        polls += 1

        key = _alert_drain_key(summary)
        if key == last_key:
            stable_count += 1
        else:
            stable_count = 1
            last_key = key

        elapsed = time.time() - started
        _emit_progress(
            progress_callback,
            "replay_finalize_tick",
            elapsed_sec=round(elapsed, 1),
            timeout_sec=timeout_sec,
            min_wait_sec=min_wait_sec,
            stable_polls=stable_count,
            required_stable_polls=stable_polls,
            web_alert_count=summary.get("web_alert_count", 0),
            all_alert_count=summary.get("wazuh_diagnostics", {}).get("all_alert_count", 0),
        )

        if time.time() >= min_deadline and stable_count >= stable_polls:
            reason = "stable"
            break
        if time.time() >= deadline:
            reason = "timeout"
            break

    stats = {
        "reason": reason,
        "polls": polls,
        "stable_polls": stable_count,
        "elapsed_sec": round(time.time() - started, 4),
        "parse_elapsed_sec": round(parse_elapsed, 4),
        "web_alert_count": summary.get("web_alert_count", 0),
        "all_alert_count": summary.get("wazuh_diagnostics", {}).get("all_alert_count", 0),
    }
    return summary, stats


def _load_new_response_events(
    *,
    container_name: str,
    scratch_path: str,
    processed_count: int,
) -> tuple[list[dict[str, Any]], int]:
    if not _copy_container_file(container_name, CONTAINER_RESPONSE_EVENTS, scratch_path):
        return [], processed_count

    with open(scratch_path, "r", encoding="utf-8") as f:
        lines = [line.strip() for line in f if line.strip()]

    new_events: list[dict[str, Any]] = []
    for raw_line in lines[processed_count:]:
        try:
            payload = json.loads(raw_line)
        except json.JSONDecodeError:
            continue

        alert = payload.get("parameters", {}).get("alert", {})
        if not isinstance(alert, dict) or not is_web_alert(alert):
            continue

        ip = extract_ip_from_alert(alert)
        command = payload.get("command")
        wall_ts = parse_wazuh_timestamp(alert.get("timestamp"))
        logical_ts = parse_apache_time(str(alert.get("full_log", ""))) or wall_ts
        if not ip or command != "add":
            continue

        new_events.append(
            {
                "entity_id": ip,
                "block_start_ts": logical_ts.isoformat() if logical_ts else None,
                "block_start_wall_ts": wall_ts.isoformat() if wall_ts else None,
                "command": command,
                "rule_id": alert.get("rule", {}).get("id"),
                "rule_level": alert.get("rule", {}).get("level"),
            }
        )

    return new_events, len(lines)


def _load_new_alert_block_events(
    *,
    container_name: str,
    scratch_path: str,
    processed_count: int,
    block_level_threshold: int,
) -> tuple[list[dict[str, Any]], int]:
    if not _copy_container_file(container_name, CONTAINER_ALERTS_JSON, scratch_path):
        return [], processed_count

    alerts, _malformed = _read_json_alert_lines(scratch_path)
    new_events: list[dict[str, Any]] = []
    for alert in alerts[processed_count:]:
        if not is_web_alert(alert) or _rule_level(alert) < block_level_threshold:
            continue

        ip = extract_ip_from_alert(alert)
        if not ip:
            continue

        wall_ts = parse_wazuh_timestamp(alert.get("timestamp"))
        logical_ts = parse_apache_time(str(alert.get("full_log", ""))) or wall_ts
        new_events.append(
            {
                "entity_id": ip,
                "block_start_ts": logical_ts.isoformat() if logical_ts else None,
                "block_start_wall_ts": wall_ts.isoformat() if wall_ts else None,
                "command": "alert_level_threshold",
                "rule_id": alert.get("rule", {}).get("id"),
                "rule_level": alert.get("rule", {}).get("level"),
            }
        )

    return new_events, len(alerts)


def _open_container_log_writer(container_name: str) -> subprocess.Popen:
    return subprocess.Popen(
        [
            "docker",
            "exec",
            "-i",
            container_name,
            "sh",
            "-c",
            f"cat >> {CONTAINER_MONITORED_LOG}",
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
    )


def _close_container_log_writer(writer: subprocess.Popen) -> None:
    if writer.stdin:
        writer.stdin.close()
    try:
        return_code = writer.wait(timeout=30)
    except subprocess.TimeoutExpired as exc:
        writer.kill()
        raise RuntimeError("Timed out while closing Wazuh log writer") from exc

    stderr = writer.stderr.read().strip() if writer.stderr else ""
    if return_code != 0:
        raise RuntimeError(f"Wazuh log writer failed with code {return_code}: {stderr}")


def _write_lines_to_container_log(container_name: str, lines: Iterable[str]) -> None:
    payload = "".join(f"{line}\n" for line in lines)
    if not payload:
        return
    run_cmd(
        [
            "docker",
            "exec",
            "-i",
            container_name,
            "sh",
            "-c",
            f"cat >> {CONTAINER_MONITORED_LOG}",
        ],
        input_text=payload,
    )


def _inject_events(
    *,
    writer: subprocess.Popen,
    events,
    previous_ts: datetime | None,
    time_compression_factor: float,
    replay_delays_enabled: bool,
) -> tuple[datetime | None, dict[str, float]]:
    if writer.stdin is None:
        raise RuntimeError("Wazuh log writer stdin is not available")
    if replay_delays_enabled and time_compression_factor <= 0:
        raise ValueError("time_compression_factor must be greater than zero")

    started = time.time()
    stats = {
        "event_count": 0.0,
        "inject_elapsed_sec": 0.0,
        "scheduled_replay_sleep_sec": 0.0,
        "actual_replay_sleep_sec": 0.0,
    }
    for event in events:
        if replay_delays_enabled and previous_ts and event.timestamp:
            delay = (event.timestamp - previous_ts).total_seconds() / time_compression_factor
            if delay > 0:
                sleep_started = time.time()
                time.sleep(delay)
                stats["scheduled_replay_sleep_sec"] += delay
                stats["actual_replay_sleep_sec"] += time.time() - sleep_started
        if writer.poll() is not None:
            raise RuntimeError("Wazuh log writer exited before replay completed")
        writer.stdin.write(event.line + "\n")
        writer.stdin.flush()
        stats["event_count"] += 1
        if event.timestamp:
            previous_ts = event.timestamp
    stats["inject_elapsed_sec"] = time.time() - started
    return previous_ts, stats


def _runtime_diagnostics(container_name: str) -> dict[str, Any]:
    return {
        "wazuh_status": run_cmd(
            ["docker", "exec", container_name, "/var/ossec/bin/wazuh-control", "status"],
            check=False,
        ),
        "ossec_log_tail": run_cmd(
            [
                "docker",
                "exec",
                container_name,
                "sh",
                "-c",
                "tail -n 80 /var/ossec/logs/ossec.log 2>/dev/null || true",
            ],
            check=False,
        ),
    }


def _run_canary_preflight(
    *,
    container_name: str,
    alerts_scratch: str,
    block_level_threshold: int,
    timeout_sec: int = 60,
    progress_callback: ProgressCallback | None = None,
) -> dict[str, Any]:
    started = time.time()
    preflight: dict[str, Any] = {
        "passed": False,
        "canary_ip": CANARY_IP,
        "canary_line": CANARY_LINE,
        "timeout_sec": timeout_sec,
    }

    _emit_progress(
        progress_callback,
        "preflight_start",
        container_name=container_name,
        timeout_sec=timeout_sec,
        canary_ip=CANARY_IP,
    )
    _clear_container_runtime_files(container_name)
    _write_lines_to_container_log(container_name, [CANARY_LINE])

    last_summary = classify_wazuh_alerts([], block_level_threshold=block_level_threshold)
    deadline = time.time() + timeout_sec
    while time.time() < deadline:
        time.sleep(2)
        elapsed = time.time() - started
        last_summary = _parse_alerts(
            container_name=container_name,
            scratch_path=alerts_scratch,
            block_level_threshold=block_level_threshold,
        )
        _emit_progress(
            progress_callback,
            "preflight_tick",
            elapsed_sec=round(elapsed, 1),
            timeout_sec=timeout_sec,
            web_alert_count=last_summary.get("web_alert_count", 0),
            non_web_alert_count=last_summary.get("non_web_alert_count", 0),
        )
        info = last_summary["alerts_by_ip"].get(CANARY_IP)
        if info:
            preflight.update(
                {
                    "passed": True,
                    "duration_sec": round(time.time() - started, 4),
                    "rule_ids": info.get("rule_ids", []),
                    "max_level": info.get("max_level"),
                    "web_alert_count": last_summary.get("web_alert_count", 0),
                }
            )
            _emit_progress(
                progress_callback,
                "preflight_passed",
                elapsed_sec=round(time.time() - started, 1),
                web_alert_count=last_summary.get("web_alert_count", 0),
                rule_ids=info.get("rule_ids", []),
                max_level=info.get("max_level"),
            )
            break

    if not preflight["passed"]:
        preflight.update(
            {
                "duration_sec": round(time.time() - started, 4),
                "reason": "Wazuh did not emit a web alert for the canary Apache attack line.",
                "last_alert_summary": {
                    "web_alert_count": last_summary.get("web_alert_count", 0),
                    "non_web_alert_count": last_summary.get("non_web_alert_count", 0),
                    "wazuh_diagnostics": last_summary.get("wazuh_diagnostics", {}),
                },
                "runtime_diagnostics": _runtime_diagnostics(container_name),
            }
        )
        _emit_progress(
            progress_callback,
            "preflight_failed",
            elapsed_sec=round(time.time() - started, 1),
            reason=preflight["reason"],
            web_alert_count=last_summary.get("web_alert_count", 0),
        )

    _clear_container_runtime_files(container_name)
    _restart_wazuh(container_name, progress_callback=progress_callback)
    _clear_container_runtime_files(container_name)
    return preflight


def _build_rule_coverage_map(
    manifest: dict[str, Any],
    alerts_by_ip: dict[str, dict[str, Any]],
    *,
    block_level_threshold: int,
) -> dict[str, dict[str, Any]]:
    coverage: dict[str, dict[str, Any]] = {}
    for attack in manifest.get("attack_instances", []):
        category = attack.get("category", "unknown")
        entry = coverage.setdefault(
            category,
            {
                "label": attack.get("label", category),
                "total_count": 0,
                "detected_count": 0,
                "blocked_count": 0,
                "monitored_count": 0,
                "triggered_rule_ids": set(),
                "max_level": 0,
            },
        )
        entry["total_count"] += 1
        info = alerts_by_ip.get(attack.get("entity_id"))
        if not info:
            continue

        entry["detected_count"] += 1
        entry["triggered_rule_ids"].update(info.get("rule_ids", []))
        entry["max_level"] = max(entry["max_level"], int(info.get("max_level", 0)))
        if int(info.get("max_level", 0)) >= block_level_threshold:
            entry["blocked_count"] += 1
        else:
            entry["monitored_count"] += 1

    for entry in coverage.values():
        total = entry["total_count"]
        entry["triggered_rule_ids"] = sorted(entry["triggered_rule_ids"])
        entry["rate"] = round(entry["detected_count"] / total, 4) if total else 0
    return dict(sorted(coverage.items()))


def _build_block_records(
    alerts_by_ip: dict[str, dict[str, Any]],
    blocked_ips: set[str],
    *,
    block_duration_sec: int,
) -> list[dict[str, Any]]:
    records = []
    for ip in sorted(blocked_ips):
        info = alerts_by_ip[ip]
        block_start_ts = info.get("first_block_ts") or info.get("first_detection_ts")
        block_end_ts = None
        block_start_dt = parse_wazuh_timestamp(block_start_ts)
        if block_start_dt:
            block_end_ts = (block_start_dt + timedelta(seconds=block_duration_sec)).isoformat()
        records.append(
            {
                "entity_id": ip,
                "source": "wazuh",
                "reason": f"max_level={info.get('max_level')}",
                "duration_sec": block_duration_sec,
                "block_start_ts": block_start_ts,
                "block_end_ts": block_end_ts,
            }
        )
    return records


def _invalid_metrics() -> dict[str, Any]:
    return {
        "TP": None,
        "FP": None,
        "FN": None,
        "TN": None,
        "accuracy": None,
        "precision": None,
        "recall": None,
        "f1_score": None,
    }


def _empty_per_category(manifest: dict[str, Any]) -> dict[str, dict[str, Any]]:
    categories: dict[str, dict[str, Any]] = {}
    for attack in manifest.get("attack_instances", []):
        category = attack.get("category", "unknown")
        entry = categories.setdefault(
            category,
            {
                "label": attack.get("label", category),
                "total": 0,
                "detected": None,
                "blocked": None,
                "monitored": None,
                "missed": None,
                "rate": None,
            },
        )
        entry["total"] += 1
    return dict(sorted(categories.items()))


def _estimate_replay_windows(manifest: dict[str, Any], window_mode: str, window_value: int) -> int | None:
    if window_value <= 0:
        return None

    event_index = manifest.get("event_index", [])
    if window_mode == "count":
        return max(1, (len(event_index) + window_value - 1) // window_value)

    timestamps = []
    for item in event_index:
        if not item.get("timestamp"):
            continue
        try:
            timestamps.append(datetime.fromisoformat(item["timestamp"]))
        except ValueError:
            continue
    if not timestamps:
        return None

    duration_sec = max(0.0, (max(timestamps) - min(timestamps)).total_seconds())
    return max(1, int(duration_sec // window_value) + 1)


def _wazuh_run_metadata(
    *,
    mode: str,
    window_mode: str,
    window_value: int,
    block_duration_sec: int,
    time_compression_factor: float,
    replay_delays_enabled: bool,
    post_window_wait_sec: float,
    final_drain_wait_sec: float,
    final_drain_timeout_sec: float,
    final_drain_poll_sec: float,
    final_drain_stable_polls: int,
    block_level_threshold: int,
) -> dict[str, Any]:
    replay_timing_mode = "time-compressed-online" if replay_delays_enabled else "offline-batch"
    tracked = {
        "image": WAZUH_IMAGE,
        "mode": mode,
        "window_mode": window_mode,
        "window_value": window_value,
        "block_duration_sec": block_duration_sec,
        "time_compression_factor": time_compression_factor,
        "replay_timing_mode": replay_timing_mode,
        "replay_delays_enabled": replay_delays_enabled,
        "post_window_wait_sec": post_window_wait_sec,
        "final_drain_wait_sec": final_drain_wait_sec,
        "final_drain_timeout_sec": final_drain_timeout_sec,
        "final_drain_poll_sec": final_drain_poll_sec,
        "final_drain_stable_polls": final_drain_stable_polls,
        "block_level_threshold": block_level_threshold,
        "suppression_mode": SUPPRESSION_MODE,
        "suppression_applies_to": SUPPRESSION_APPLIES_TO,
        "custom_detection_rules": False,
        "harness_only": True,
    }
    fingerprint = hashlib.sha256(
        json.dumps(tracked, sort_keys=True, ensure_ascii=False).encode("utf-8")
    ).hexdigest()
    return {**tracked, "config_fingerprint": fingerprint}


def run_wazuh_replay(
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
    time_compression_factor: float,
    block_level_threshold: int,
    container_name: str,
    host_monitored_log: str,
    replay_delays_enabled: bool | None = None,
    post_window_wait_sec: float | None = None,
    final_drain_wait_sec: float | None = None,
    final_drain_timeout_sec: float | None = None,
    final_drain_poll_sec: float = 2.0,
    final_drain_stable_polls: int = 3,
    progress_callback: ProgressCallback | None = None,
) -> dict[str, Any]:
    if replay_delays_enabled is None:
        replay_delays_enabled = mode == "simulation"
    if post_window_wait_sec is None:
        post_window_wait_sec = 2.0 if mode == "simulation" else 0.75
    if final_drain_wait_sec is None:
        final_drain_wait_sec = 10.0 if mode == "benchmark" and not replay_delays_enabled else 5.0
    if final_drain_timeout_sec is None:
        final_drain_timeout_sec = 90.0 if mode == "benchmark" and not replay_delays_enabled else 15.0
    if post_window_wait_sec < 0:
        raise ValueError("post_window_wait_sec must be non-negative")
    if final_drain_wait_sec < 0:
        raise ValueError("final_drain_wait_sec must be non-negative")
    if final_drain_timeout_sec < final_drain_wait_sec:
        raise ValueError("final_drain_timeout_sec must be greater than or equal to final_drain_wait_sec")
    if final_drain_poll_sec <= 0:
        raise ValueError("final_drain_poll_sec must be greater than zero")
    if final_drain_stable_polls <= 0:
        raise ValueError("final_drain_stable_polls must be greater than zero")
    if replay_delays_enabled and time_compression_factor <= 0:
        raise ValueError("time_compression_factor must be greater than zero when replay delays are enabled")

    function_started = time.time()
    replay_timing_mode = "time-compressed-online" if replay_delays_enabled else "offline-batch"
    timing_breakdown: dict[str, float] = {
        "container_setup_sec": 0.0,
        "configure_sec": 0.0,
        "canary_preflight_sec": 0.0,
        "replay_total_sec": 0.0,
        "inject_elapsed_sec": 0.0,
        "scheduled_replay_sleep_sec": 0.0,
        "actual_replay_sleep_sec": 0.0,
        "scheduled_post_window_wait_sec": 0.0,
        "actual_post_window_wait_sec": 0.0,
        "response_poll_sec": 0.0,
        "progress_alert_poll_sec": 0.0,
        "scheduled_final_drain_wait_sec": 0.0,
        "actual_final_drain_wait_sec": 0.0,
        "final_drain_parse_sec": 0.0,
        "final_response_poll_sec": 0.0,
        "final_alert_parse_sec": 0.0,
        "cleanup_sec": 0.0,
    }

    _emit_progress(progress_callback, "docker_check")
    check_docker()
    _emit_progress(progress_callback, "docker_ready")

    manifest = ensure_manifest(
        manifest_path=manifest_path,
        log_path=log_path,
        truth_path=truth_path,
    )
    estimated_windows = _estimate_replay_windows(manifest, window_mode, window_value)
    _emit_progress(
        progress_callback,
        "manifest_ready",
        dataset_id=manifest.get("dataset_id"),
        line_count=manifest.get("line_count", len(manifest.get("event_index", []))),
        event_count=len(manifest.get("event_index", [])),
        window_mode=window_mode,
        window_value=window_value,
        estimated_windows=estimated_windows,
    )
    response_policy = SuppressionPolicy(
        enabled=enable_suppression,
        default_block_duration_sec=block_duration_sec,
        name=SUPPRESSION_MODE if enable_suppression else "disabled",
    )

    output_dir = os.path.dirname(os.path.abspath(output_file))
    if output_dir:
        os.makedirs(output_dir, exist_ok=True)
    response_scratch = os.path.join(output_dir, "wazuh_response_events_tmp.jsonl")
    alerts_scratch = os.path.join(output_dir, "wazuh_alerts_tmp.json")

    alert_summary = classify_wazuh_alerts([], block_level_threshold=block_level_threshold)
    canary_preflight: dict[str, Any] = {"passed": False, "reason": "not_run"}
    final_drain_stats: dict[str, Any] = {"reason": "not_run"}
    window_timings: list[dict[str, Any]] = []
    active_response_block_events: list[dict[str, Any]] = []
    alert_derived_block_events: list[dict[str, Any]] = []
    previous_ts = None
    processed_responses = 0
    processed_alerts = 0
    last_window_decision_ts = None
    valid_run = False
    invalid_reason = None
    execution_time = 0.0

    try:
        phase_started = time.time()
        setup_wazuh_container(
            container_name,
            host_monitored_log,
            progress_callback=progress_callback,
        )
        timing_breakdown["container_setup_sec"] += time.time() - phase_started
        phase_started = time.time()
        configure_wazuh(
            container_name=container_name,
            block_level_threshold=block_level_threshold,
            block_duration_sec=block_duration_sec,
            progress_callback=progress_callback,
        )
        timing_breakdown["configure_sec"] += time.time() - phase_started
        phase_started = time.time()
        canary_preflight = _run_canary_preflight(
            container_name=container_name,
            alerts_scratch=alerts_scratch,
            block_level_threshold=block_level_threshold,
            progress_callback=progress_callback,
        )
        timing_breakdown["canary_preflight_sec"] += time.time() - phase_started

        if not canary_preflight.get("passed"):
            invalid_reason = canary_preflight.get("reason", "Wazuh canary preflight failed.")
        else:
            valid_run = True
            start_time = time.time()
            last_alert_poll = 0.0
            progress_web_alert_count = 0
            _emit_progress(
                progress_callback,
                "replay_start",
                estimated_windows=estimated_windows,
                event_count=len(manifest.get("event_index", [])),
                suppression_enabled=enable_suppression,
                replay_timing_mode=replay_timing_mode,
                replay_delays_enabled=replay_delays_enabled,
                post_window_wait_sec=post_window_wait_sec,
                final_drain_wait_sec=final_drain_wait_sec,
                final_drain_timeout_sec=final_drain_timeout_sec,
            )
            writer = _open_container_log_writer(container_name)
            try:
                for window in replay_stream(
                    manifest,
                    window_mode=window_mode,
                    window_value=window_value,
                    suppression_policy=response_policy,
                ):
                    if not window.events:
                        continue

                    window_start = time.time()
                    last_window_decision_ts = window.decision_ts
                    _emit_progress(
                        progress_callback,
                        "replay_window_start",
                        window_index=window.window_index,
                        estimated_windows=estimated_windows,
                        event_count=len(window.events),
                        delivered_events=response_policy.delivered_events,
                        suppressed_events_count=response_policy.suppressed_events_count,
                    )
                    previous_ts, inject_stats = _inject_events(
                        writer=writer,
                        events=window.events,
                        previous_ts=previous_ts,
                        time_compression_factor=time_compression_factor,
                        replay_delays_enabled=replay_delays_enabled,
                    )
                    timing_breakdown["inject_elapsed_sec"] += inject_stats["inject_elapsed_sec"]
                    timing_breakdown["scheduled_replay_sleep_sec"] += inject_stats["scheduled_replay_sleep_sec"]
                    timing_breakdown["actual_replay_sleep_sec"] += inject_stats["actual_replay_sleep_sec"]
                    if post_window_wait_sec > 0:
                        wait_started = time.time()
                        time.sleep(post_window_wait_sec)
                        timing_breakdown["scheduled_post_window_wait_sec"] += post_window_wait_sec
                        timing_breakdown["actual_post_window_wait_sec"] += time.time() - wait_started

                    phase_started = time.time()
                    new_block_events, processed_responses = _load_new_response_events(
                        container_name=container_name,
                        scratch_path=response_scratch,
                        processed_count=processed_responses,
                    )
                    active_response_block_events.extend(new_block_events)
                    alert_block_events, processed_alerts = _load_new_alert_block_events(
                        container_name=container_name,
                        scratch_path=alerts_scratch,
                        processed_count=processed_alerts,
                        block_level_threshold=block_level_threshold,
                    )
                    alert_derived_block_events.extend(alert_block_events)
                    new_block_events.extend(alert_block_events)
                    timing_breakdown["response_poll_sec"] += time.time() - phase_started
                    for event in new_block_events:
                        decision_ts = parse_wazuh_timestamp(event.get("block_start_ts")) or last_window_decision_ts
                        response_policy.block(
                            event["entity_id"],
                            decision_ts=decision_ts,
                            duration_sec=block_duration_sec,
                            source="wazuh",
                            reason=f"rule_id={event.get('rule_id')}; source={event.get('command', 'active_response')}",
                        )

                    if progress_callback and time.time() - last_alert_poll >= 10:
                        phase_started = time.time()
                        progress_alert_summary = _parse_alerts(
                            container_name=container_name,
                            scratch_path=alerts_scratch,
                            block_level_threshold=block_level_threshold,
                        )
                        timing_breakdown["progress_alert_poll_sec"] += time.time() - phase_started
                        progress_web_alert_count = progress_alert_summary.get("web_alert_count", 0)
                        last_alert_poll = time.time()

                    window_timings.append(
                        {
                            "window_index": window.window_index,
                            "event_count": len(window.events),
                            "start_ts": window.start_ts.isoformat() if window.start_ts else None,
                            "end_ts": window.end_ts.isoformat() if window.end_ts else None,
                            "inject_elapsed_sec": round(inject_stats["inject_elapsed_sec"], 4),
                            "scheduled_replay_sleep_sec": round(inject_stats["scheduled_replay_sleep_sec"], 4),
                            "actual_replay_sleep_sec": round(inject_stats["actual_replay_sleep_sec"], 4),
                            "post_window_wait_sec": post_window_wait_sec,
                            "processing_time_sec": round(time.time() - window_start, 4),
                        }
                    )
                    _emit_progress(
                        progress_callback,
                        "replay_window_done",
                        window_index=window.window_index,
                        completed_windows=len(window_timings),
                        estimated_windows=estimated_windows,
                        event_count=len(window.events),
                        delivered_events=response_policy.delivered_events,
                        suppressed_events_count=response_policy.suppressed_events_count,
                        block_events_count=len(response_policy.block_events),
                        web_alert_count=progress_web_alert_count,
                        processing_time_sec=round(time.time() - window_start, 4),
                    )
            finally:
                _close_container_log_writer(writer)

            _emit_progress(
                progress_callback,
                "replay_finalize_wait",
                wait_sec=final_drain_wait_sec,
                timeout_sec=final_drain_timeout_sec,
                stable_polls=final_drain_stable_polls,
            )
            alert_summary, final_drain_stats = _wait_for_final_alert_drain(
                container_name=container_name,
                scratch_path=alerts_scratch,
                block_level_threshold=block_level_threshold,
                min_wait_sec=final_drain_wait_sec,
                timeout_sec=final_drain_timeout_sec,
                poll_sec=final_drain_poll_sec,
                stable_polls=final_drain_stable_polls,
                progress_callback=progress_callback,
            )
            timing_breakdown["scheduled_final_drain_wait_sec"] += final_drain_wait_sec
            timing_breakdown["actual_final_drain_wait_sec"] += float(final_drain_stats["elapsed_sec"])
            timing_breakdown["final_drain_parse_sec"] += float(final_drain_stats["parse_elapsed_sec"])
            timing_breakdown["final_alert_parse_sec"] += float(final_drain_stats["parse_elapsed_sec"])
            phase_started = time.time()
            new_block_events, processed_responses = _load_new_response_events(
                container_name=container_name,
                scratch_path=response_scratch,
                processed_count=processed_responses,
            )
            active_response_block_events.extend(new_block_events)
            timing_breakdown["final_response_poll_sec"] += time.time() - phase_started
            for event in new_block_events:
                decision_ts = parse_wazuh_timestamp(event.get("block_start_ts")) or last_window_decision_ts
                response_policy.block(
                    event["entity_id"],
                    decision_ts=decision_ts,
                    duration_sec=block_duration_sec,
                    source="wazuh",
                    reason=f"rule_id={event.get('rule_id')}",
                )

            _emit_progress(
                progress_callback,
                "alerts_parsed",
                web_alert_count=alert_summary["web_alert_count"],
                non_web_alert_count=alert_summary["non_web_alert_count"],
                blocked_count=len(alert_summary["blocked_ips"]),
                monitored_count=len(alert_summary["monitored_ips"]),
            )
            execution_time = time.time() - start_time
            timing_breakdown["replay_total_sec"] = execution_time
            _emit_progress(
                progress_callback,
                "replay_done",
                execution_time_sec=round(execution_time, 4),
                delivered_events=response_policy.delivered_events,
                suppressed_events_count=response_policy.suppressed_events_count,
            )
    finally:
        _emit_progress(progress_callback, "cleanup_start", container_name=container_name)
        phase_started = time.time()
        run_cmd(["docker", "rm", "-f", container_name], check=False)
        timing_breakdown["cleanup_sec"] += time.time() - phase_started
        _emit_progress(progress_callback, "cleanup_done", container_name=container_name)

    alerts_by_ip = alert_summary["alerts_by_ip"]
    detected_ips = set(alerts_by_ip)
    blocked_ips = set(alert_summary["blocked_ips"]) if valid_run else set()
    monitored_ips = set(alert_summary["monitored_ips"]) if valid_run else set()
    classification_block_records = _build_block_records(
        alerts_by_ip,
        blocked_ips,
        block_duration_sec=block_duration_sec,
    )
    online_response_supported = not (
        mode == "simulation"
        and enable_suppression
        and bool(classification_block_records)
        and not response_policy.block_events
    )

    if valid_run:
        metric_summary = compute_ip_metrics(
            manifest,
            detected_ips=detected_ips,
            blocked_ips=blocked_ips,
            monitored_ips=monitored_ips,
        )
        metrics = metric_summary["metrics"]
        entity_level = metric_summary["entity_level"]
        per_category = metric_summary["per_category"]
        event_level = compute_event_level_metrics(
            manifest,
            detected_ips=detected_ips,
            blocked_ips=blocked_ips,
            monitored_ips=monitored_ips,
        )
    else:
        metrics = _invalid_metrics()
        entity_level = _invalid_metrics()
        per_category = _empty_per_category(manifest)
        event_level = {}

    detection_records = [
        {"entity_id": ip, "decision_ts": info["first_detection_ts"]}
        for ip, info in alerts_by_ip.items()
        if info.get("first_detection_ts")
    ]
    per_attack = build_per_attack_timeline(
        manifest,
        detection_records=detection_records,
        block_records=classification_block_records,
        suppressed_by_entity=response_policy.suppressed_by_entity,
    )
    response_level = compute_response_level_metrics(
        manifest,
        detected_ips=detected_ips if valid_run else set(),
        blocked_ips=blocked_ips,
        monitored_ips=monitored_ips,
        detection_records=detection_records,
        block_records=classification_block_records,
        suppressed_by_entity=response_policy.suppressed_by_entity,
    ) if valid_run else {}

    response_summary = response_policy.to_summary()
    response_summary["classification_block_events"] = classification_block_records

    diagnostics = alert_summary["wazuh_diagnostics"]
    diagnostics["active_response_web_block_events"] = active_response_block_events
    diagnostics["alert_derived_replay_block_events"] = alert_derived_block_events
    timing_breakdown["total_wall_clock_sec"] = time.time() - function_started
    timing_breakdown["windows_processed"] = float(len(window_timings))
    timing_breakdown_report = {
        key: round(value, 4)
        for key, value in timing_breakdown.items()
    }
    quality_flags = build_quality_flags(
        manifest,
        action_entities=detected_ips if valid_run else set(),
        detection_records=detection_records,
        block_records=classification_block_records,
        api_instrumentation=None,
        mode=mode,
        engine=f"Wazuh SIEM Manager ({WAZUH_IMAGE})",
        suppression_enabled=enable_suppression,
        online_response_supported=online_response_supported,
    )
    if final_drain_stats.get("reason") == "timeout":
        quality_flags.setdefault("warnings", []).append("wazuh_final_alert_drain_timeout")
        quality_flags["scientific_validity"] = "diagnostic"

    report = {
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "engine": f"Wazuh SIEM Manager ({WAZUH_IMAGE})",
        "mode": mode,
        "valid_run": valid_run,
        "invalid_reason": invalid_reason,
        "dataset_id": manifest["dataset_id"],
        "manifest_path": os.path.abspath(manifest_path),
        "run_metadata": _wazuh_run_metadata(
            mode=mode,
            window_mode=window_mode,
            window_value=window_value,
            block_duration_sec=block_duration_sec,
            time_compression_factor=time_compression_factor,
            replay_delays_enabled=replay_delays_enabled,
            post_window_wait_sec=post_window_wait_sec,
            final_drain_wait_sec=final_drain_wait_sec,
            final_drain_timeout_sec=final_drain_timeout_sec,
            final_drain_poll_sec=final_drain_poll_sec,
            final_drain_stable_polls=final_drain_stable_polls,
            block_level_threshold=block_level_threshold,
        ),
        "window_mode": window_mode,
        "window_value": window_value,
        "time_compression_factor": time_compression_factor,
        "replay_timing_mode": replay_timing_mode,
        "replay_delays_enabled": replay_delays_enabled,
        "post_window_wait_sec": post_window_wait_sec,
        "final_drain_wait_sec": final_drain_wait_sec,
        "final_drain_timeout_sec": final_drain_timeout_sec,
        "final_drain_poll_sec": final_drain_poll_sec,
        "final_drain_stable_polls": final_drain_stable_polls,
        "block_duration_policy": {
            "default_duration_sec": block_duration_sec,
            "wazuh_active_response_level": block_level_threshold,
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
        "metrics": metrics,
        "entity_level": entity_level,
        "event_level": event_level,
        "response_level": response_level,
        "quality_flags": quality_flags,
        "online_response_supported": online_response_supported,
        "deterministic_filter_annotations": build_deterministic_filter_annotations(manifest),
        "blocked_ips": sorted(blocked_ips),
        "monitored_ips": sorted(monitored_ips),
        "per_category": per_category,
        "per_attack_ttd": per_attack,
        "response_policy_summary": response_summary,
        "alerts_by_ip": alerts_by_ip,
        "web_alert_count": alert_summary["web_alert_count"],
        "non_web_alert_count": alert_summary["non_web_alert_count"],
        "rule_severity_distribution": alert_summary["rule_severity_distribution"],
        "rule_coverage_map": _build_rule_coverage_map(
            manifest,
            alerts_by_ip,
            block_level_threshold=block_level_threshold,
        ) if valid_run else {},
        "wazuh_diagnostics": diagnostics,
        "canary_preflight": canary_preflight,
        "final_drain": final_drain_stats,
        "timing_breakdown": timing_breakdown_report,
        "window_timings": window_timings,
    }

    with open(output_file, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
    _emit_progress(
        progress_callback,
        "report_written",
        output_file=output_file,
        valid_run=valid_run,
        f1_score=metrics.get("f1_score"),
    )
    return report


