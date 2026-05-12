"""Replay engine for canonical benchmarks and online IDS simulations."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Iterator

from comparison.manifest import load_manifest


SUPPRESSION_MODE = "logical_time_block_filter"
SUPPRESSION_APPLIES_TO = ["benchmark", "simulation"]


def _parse_iso(ts: str | None) -> datetime | None:
    if not ts:
        return None
    return datetime.fromisoformat(ts)


@dataclass(slots=True)
class ReplayEvent:
    line_idx: int
    ip: str
    line: str
    timestamp: datetime | None
    attack_id: str | None
    category: str | None
    is_attack_owner: bool
    is_attack_event: bool
    event_role: str


@dataclass(slots=True)
class ReplayWindow:
    window_index: int
    mode: str
    value: int
    start_ts: datetime | None
    end_ts: datetime | None
    events: list[ReplayEvent]

    @property
    def lines(self) -> list[str]:
        return [event.line for event in self.events]

    @property
    def decision_ts(self) -> datetime | None:
        if self.events:
            return self.events[-1].timestamp or self.end_ts
        return self.end_ts or self.start_ts


class SuppressionPolicy:
    """Tracks monitor/block decisions and decides whether future events are suppressed."""

    def __init__(
        self,
        *,
        enabled: bool,
        default_block_duration_sec: int | None = None,
        name: str | None = None,
    ) -> None:
        self.enabled = enabled
        self.default_block_duration_sec = default_block_duration_sec
        self.name = name or ("suppressed" if enabled else "disabled")
        self.active_blocks: dict[str, dict[str, Any]] = {}
        self.block_events: list[dict[str, Any]] = []
        self.monitor_events: list[dict[str, Any]] = []
        self.delivered_events = 0
        self.suppressed_events_count = 0
        self.suppressed_by_entity: dict[str, int] = {}

    def _expire_if_needed(self, entity_id: str, event_ts: datetime | None) -> None:
        if not event_ts:
            return
        current = self.active_blocks.get(entity_id)
        if not current:
            return
        end_ts = current.get("block_end_ts")
        if end_ts and event_ts >= end_ts:
            self.active_blocks.pop(entity_id, None)

    def is_suppressed(self, entity_id: str, event_ts: datetime | None) -> bool:
        if not self.enabled:
            return False
        self._expire_if_needed(entity_id, event_ts)
        current = self.active_blocks.get(entity_id)
        if not current:
            return False
        end_ts = current.get("block_end_ts")
        if end_ts is None:
            return True
        if event_ts is None:
            return True
        return event_ts < end_ts

    def block(
        self,
        entity_id: str,
        *,
        decision_ts: datetime | None,
        duration_sec: int | None,
        source: str,
        reason: str,
    ) -> dict[str, Any]:
        if duration_sec is None:
            duration_sec = self.default_block_duration_sec
        block_start = decision_ts
        block_end = (
            decision_ts + timedelta(seconds=duration_sec)
            if decision_ts and duration_sec is not None
            else None
        )

        current = self.active_blocks.get(entity_id)
        if current:
            current_end = current.get("block_end_ts")
            if current_end is None or block_end is None:
                block_end = None
            elif current_end > block_end:
                block_end = current_end

        record = {
            "entity_id": entity_id,
            "source": source,
            "reason": reason,
            "duration_sec": duration_sec,
            "block_start_ts": block_start.isoformat() if block_start else None,
            "block_end_ts": block_end.isoformat() if block_end else None,
        }
        self.block_events.append(record)
        self.active_blocks[entity_id] = {
            "source": source,
            "reason": reason,
            "duration_sec": duration_sec,
            "block_start_ts": block_start,
            "block_end_ts": block_end,
        }
        return record

    def monitor(
        self,
        entity_id: str,
        *,
        decision_ts: datetime | None,
        source: str,
        description: str,
    ) -> dict[str, Any]:
        record = {
            "entity_id": entity_id,
            "source": source,
            "description": description,
            "decision_ts": decision_ts.isoformat() if decision_ts else None,
        }
        self.monitor_events.append(record)
        return record

    def note_delivered(self, event: ReplayEvent) -> None:
        self.delivered_events += 1

    def note_suppressed(self, event: ReplayEvent) -> None:
        self.suppressed_events_count += 1
        self.suppressed_by_entity[event.ip] = self.suppressed_by_entity.get(event.ip, 0) + 1

    def to_summary(self) -> dict[str, Any]:
        active_entities = sorted(self.active_blocks.keys())
        return {
            "name": self.name,
            "enabled": self.enabled,
            "default_block_duration_sec": self.default_block_duration_sec,
            "delivered_events": self.delivered_events,
            "suppressed_events_count": self.suppressed_events_count,
            "suppressed_by_entity": dict(sorted(self.suppressed_by_entity.items())),
            "active_blocked_entities": active_entities,
            "block_events": self.block_events,
            "monitor_events": self.monitor_events,
        }


def _iter_events(manifest: dict[str, Any]) -> Iterator[ReplayEvent]:
    dataset_path = manifest["dataset_path"]
    with open(dataset_path, "r", encoding="utf-8") as f:
        dataset_lines = [line.rstrip("\n") for line in f]

    for item in manifest.get("event_index", []):
        idx = item["line_idx"] - 1
        if idx < 0 or idx >= len(dataset_lines):
            continue
        yield ReplayEvent(
            line_idx=item["line_idx"],
            ip=item["ip"],
            line=dataset_lines[idx],
            timestamp=_parse_iso(item.get("timestamp")),
            attack_id=item.get("attack_id"),
            category=item.get("category"),
            is_attack_owner=bool(item.get("is_attack_owner")),
            is_attack_event=bool(item.get("is_attack_event")),
            event_role=item.get("event_role", "benign"),
        )


def replay_stream(
    manifest: str | dict[str, Any],
    window_mode: str,
    window_value: int,
    suppression_policy: SuppressionPolicy,
) -> Iterator[ReplayWindow]:
    """
    Replay an immutable dataset through count/time windows with optional suppression.
    """
    if window_value <= 0:
        raise ValueError("window_value має бути > 0")
    if window_mode not in {"count", "time"}:
        raise ValueError("window_mode має бути 'count' або 'time'")

    if isinstance(manifest, str):
        manifest = load_manifest(manifest)

    if window_mode == "count":
        buffer: list[ReplayEvent] = []
        window_index = 1

        for event in _iter_events(manifest):
            if suppression_policy.is_suppressed(event.ip, event.timestamp):
                suppression_policy.note_suppressed(event)
                continue

            suppression_policy.note_delivered(event)
            buffer.append(event)
            if len(buffer) >= window_value:
                yield ReplayWindow(
                    window_index=window_index,
                    mode="count",
                    value=window_value,
                    start_ts=buffer[0].timestamp,
                    end_ts=buffer[-1].timestamp,
                    events=buffer,
                )
                buffer = []
                window_index += 1

        if buffer:
            yield ReplayWindow(
                window_index=window_index,
                mode="count",
                value=window_value,
                start_ts=buffer[0].timestamp,
                end_ts=buffer[-1].timestamp,
                events=buffer,
            )
        return

    delta = timedelta(seconds=window_value)
    buffer = []
    window_index = 1
    bucket_start: datetime | None = None
    bucket_end: datetime | None = None

    for event in _iter_events(manifest):
        if event.timestamp is None:
            raise ValueError("time-window режим потребує timestamps у manifest.event_index")

        if bucket_start is None:
            bucket_start = event.timestamp
            bucket_end = bucket_start + delta

        while bucket_end and event.timestamp >= bucket_end:
            if buffer:
                yield ReplayWindow(
                    window_index=window_index,
                    mode="time",
                    value=window_value,
                    start_ts=bucket_start,
                    end_ts=bucket_end,
                    events=buffer,
                )
                buffer = []
            bucket_start = bucket_end
            bucket_end = bucket_start + delta
            window_index += 1

        if suppression_policy.is_suppressed(event.ip, event.timestamp):
            suppression_policy.note_suppressed(event)
            continue

        suppression_policy.note_delivered(event)
        buffer.append(event)

    if buffer and bucket_start and bucket_end:
        yield ReplayWindow(
            window_index=window_index,
            mode="time",
            value=window_value,
            start_ts=bucket_start,
            end_ts=bucket_end,
            events=buffer,
        )


