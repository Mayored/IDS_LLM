"""Utilities for reproducible dataset manifests used by benchmark/simulation runners."""

from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime
from typing import Any


def _parse_log_timestamp(line: str) -> datetime | None:
    """Parse Apache combined log timestamps into timezone-aware datetimes."""
    try:
        ts_str = line.split("[", 1)[1].split("]", 1)[0]
        return datetime.strptime(ts_str, "%d/%b/%Y:%H:%M:%S %z")
    except (IndexError, ValueError):
        return None


def sha256_file(path: str) -> str:
    """Return SHA256 hex digest for a local file."""
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_manifest(manifest_path: str) -> dict[str, Any]:
    """Load a dataset manifest from disk."""
    with open(manifest_path, "r", encoding="utf-8") as f:
        return json.load(f)


def build_manifest_from_existing(
    log_path: str,
    truth_path: str,
    manifest_path: str,
    *,
    seed: int | None = None,
    generator_version: str = "legacy-backfill",
) -> dict[str, Any]:
    """
    Build a manifest from an existing access log + ground truth pair.

    This fallback is intentionally conservative: if the original generator did not
    store exact malicious-vs-cover line ownership, every line from an anomalous IP
    is mapped to that attack instance with event_role='unknown'.
    """
    with open(truth_path, "r", encoding="utf-8") as f:
        truth = json.load(f)

    attack_details = truth.get("attack_details", {})
    attack_instances: list[dict[str, Any]] = []
    attack_by_ip: dict[str, dict[str, Any]] = {}

    for ip, detail in sorted(attack_details.items()):
        category = detail.get("category", "unknown")
        attack_id = detail.get("attack_id") or f"{category}__{ip.replace('.', '_')}"
        entry = {
            "attack_id": attack_id,
            "entity_id": ip,
            "category": category,
            "label": detail.get("label", category),
            "declared_log_count": detail.get("log_count", 0),
            "first_line_idx": None,
            "last_line_idx": None,
            "first_timestamp": None,
            "last_timestamp": None,
            "line_indices": [],
            "malicious_line_indices": [],
            "cover_line_indices": [],
            "event_role_mode": "unknown",
        }
        attack_instances.append(entry)
        attack_by_ip[ip] = entry

    event_index: list[dict[str, Any]] = []
    line_count = 0
    with open(log_path, "r", encoding="utf-8") as f:
        for line_idx, raw_line in enumerate(f, 1):
            line = raw_line.rstrip("\n")
            if not line:
                continue

            line_count += 1
            ip = line.split(" ", 1)[0]
            ts = _parse_log_timestamp(line)
            attack = attack_by_ip.get(ip)

            event_entry = {
                "line_idx": line_idx,
                "ip": ip,
                "timestamp": ts.isoformat() if ts else None,
                "attack_id": attack["attack_id"] if attack else None,
                "category": attack["category"] if attack else None,
                "is_attack_owner": bool(attack),
                "is_attack_event": bool(attack),
                "event_role": "unknown" if attack else "benign",
            }
            event_index.append(event_entry)

            if attack:
                attack["line_indices"].append(line_idx)
                attack["malicious_line_indices"].append(line_idx)
                if attack["first_line_idx"] is None:
                    attack["first_line_idx"] = line_idx
                attack["last_line_idx"] = line_idx
                if ts:
                    iso = ts.isoformat()
                    if attack["first_timestamp"] is None:
                        attack["first_timestamp"] = iso
                    attack["last_timestamp"] = iso

    log_sha = sha256_file(log_path)
    dataset_id = f"dataset_{log_sha[:12]}"
    if seed is not None:
        dataset_id += f"_seed{seed}"

    manifest = {
        "dataset_id": dataset_id,
        "seed": seed,
        "generator_version": generator_version,
        "generated_at": datetime.now().isoformat(timespec="seconds"),
        "dataset_path": os.path.abspath(log_path),
        "ground_truth_path": os.path.abspath(truth_path),
        "dataset_sha256": log_sha,
        "source_log_sha256": log_sha,
        "line_count": line_count,
        "attack_instances": attack_instances,
        "event_index": event_index,
    }

    manifest_dir = os.path.dirname(os.path.abspath(manifest_path))
    if manifest_dir:
        os.makedirs(manifest_dir, exist_ok=True)
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2, ensure_ascii=False)

    return manifest


