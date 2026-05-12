"""
Глибокий порівняльний аналіз IDS Framework vs Wazuh SIEM.

Витягує з ChromaDB та SQLite описи моніторених загроз,
сирі логи, та формує повний аналітичний звіт.
"""

import os
import sys
import json
import sqlite3
import argparse
import chromadb

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_DIR = os.path.dirname(SCRIPT_DIR)
DATA_DIR = os.path.join(PROJECT_DIR, "data")
RESULTS_DIR = os.path.join(PROJECT_DIR, "results")

# Шляхи до нових canonical report-файлів
DEFAULT_IDS_REPORT = os.path.join(RESULTS_DIR, "ids_simulation_report.json")
DEFAULT_WAZUH_REPORT = os.path.join(RESULTS_DIR, "wazuh_simulation_report.json")
TRUTH_FILE = os.path.join(DATA_DIR, "ground_truth.json")
LOG_FILE = os.path.join(DATA_DIR, "access_test.log")

# Шляхи до БД (тестова)
CHROMA_DB_DIR = os.path.join(PROJECT_DIR, "historian_vector_db")
SQLITE_DB = os.path.join(CHROMA_DB_DIR, "raw_logs.db")

# Конфіг ChromaDB
COLLECTION_NAME = "security_events"

OUTPUT_FILE = os.path.join(RESULTS_DIR, "deep_comparative_analysis.json")


def load_json(path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def get_chroma_events(entity_id, collection):
    """Витягує всі аналітичні записи (watchman_note, historian_summary) для IP."""
    try:
        results = collection.get(where={"entity_id": entity_id})
        if not results or not results.get("documents"):
            return []
        events = []
        for doc, meta in zip(results["documents"], results["metadatas"]):
            events.append({
                "event_type": meta.get("event_type", "unknown"),
                "timestamp": meta.get("timestamp", ""),
                "description": doc,
            })
        events.sort(key=lambda x: x["timestamp"])
        return events
    except Exception as e:
        return [{"error": str(e)}]


def get_sqlite_logs(entity_id, conn, limit=30):
    """Витягує сирі логи з SQLite для IP."""
    try:
        cursor = conn.execute(
            "SELECT timestamp, log FROM raw_logs WHERE entity_id = ? ORDER BY timestamp DESC LIMIT ?",
            (entity_id, limit),
        )
        rows = cursor.fetchall()
        return [{"timestamp": r[0], "log": r[1]} for r in rows]
    except Exception as e:
        return [{"error": str(e)}]


def get_access_log_lines(ip, log_file, limit=15):
    """Витягує рядки з access_test.log для конкретного IP."""
    lines = []
    with open(log_file, "r", encoding="utf-8") as f:
        for line in f:
            if line.startswith(ip + " "):
                lines.append(line.strip())
                if len(lines) >= limit:
                    break
    return lines


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Deep comparative analysis for IDS Framework vs Wazuh")
    parser.add_argument("--ids-report", default=DEFAULT_IDS_REPORT)
    parser.add_argument("--wazuh-report", default=DEFAULT_WAZUH_REPORT)
    parser.add_argument("--truth-file", default=TRUTH_FILE)
    parser.add_argument("--log-file", default=LOG_FILE)
    parser.add_argument("--output", default=OUTPUT_FILE)
    args = parser.parse_args(argv)

    print("=" * 72)
    print("  ГЛИБОКИЙ ПОРІВНЯЛЬНИЙ АНАЛІЗ: IDS Framework vs Wazuh SIEM")
    print("=" * 72)

    # 1. Завантажуємо дані
    ids_data = load_json(args.ids_report)
    wazuh_data = load_json(args.wazuh_report)
    truth = load_json(args.truth_file)

    if "Wazuh" in str(wazuh_data.get("engine")) and "valid_run" not in wazuh_data:
        raise RuntimeError(
            "Wazuh report is a legacy report without canary preflight validation. "
            "Regenerate it with `python -m comparison.cli run-wazuh --mode benchmark` before using it for comparison."
        )
    if not wazuh_data.get("valid_run", True):
        raise RuntimeError(
            "Wazuh report is marked invalid. "
            f"Reason: {wazuh_data.get('invalid_reason')}. "
            "Fix the preflight/ingestion issue before using it for scientific comparison."
        )

    injected_ips = set(truth["anomalous_ips"])
    attack_details = truth.get("attack_details", {})

    ids_blocked = set(ids_data["blocked_ips"])
    ids_monitored = set(ids_data["monitored_ips"])
    ids_operational_entities = {
        item.get("entity_id")
        for item in ids_data.get("operational_findings", [])
        if item.get("entity_id")
    }
    ids_detected = (ids_blocked | ids_monitored) - ids_operational_entities

    wazuh_blocked = set(wazuh_data["blocked_ips"])
    wazuh_monitored = set(wazuh_data["monitored_ips"])
    wazuh_detected = wazuh_blocked | wazuh_monitored

    # Зчитуємо всі IP з лог-файлу
    all_ips = set()
    with open(args.log_file, "r", encoding="utf-8") as f:
        for line in f:
            if line.strip():
                all_ips.add(line.split(" ")[0])
    normal_ips = all_ips - injected_ips

    # 2. Підключаємося до БД
    print("\n📂 Підключаємося до ChromaDB та SQLite...")
    chroma_client = chromadb.PersistentClient(path=CHROMA_DB_DIR)
    collection = chroma_client.get_collection(name=COLLECTION_NAME)
    sqlite_conn = sqlite3.connect(SQLITE_DB)

    total_chroma = collection.count()
    total_sqlite = sqlite_conn.execute("SELECT COUNT(*) FROM raw_logs").fetchone()[0]
    print(f"   ChromaDB записів: {total_chroma}")
    print(f"   SQLite raw_logs:  {total_sqlite}")

    ids_time = ids_data.get("execution_time_sec", "N/A")
    ids_speed = ids_data.get("speed_lines_per_sec", "N/A")
    wazuh_time = wazuh_data.get("execution_time_sec", "N/A")
    wazuh_speed = wazuh_data.get("speed_lines_per_sec", "N/A")

    print("\n⏱️  ПРОДУКТИВНІСТЬ (EXECUTION TIME):")
    print(f"   IDS Framework: {ids_time} sec ({ids_speed} lines/sec)")
    print(f"   Wazuh SIEM:    {wazuh_time} sec ({wazuh_speed} lines/sec)")

    # ================================================================
    # 3. IDS Framework — FALSE POSITIVES (найважливіше!)
    # ================================================================
    ids_fp_ips = ids_detected & normal_ips
    wazuh_fp_ips = wazuh_detected & normal_ips

    fp_analysis = []
    print(f"\n🔴 IDS Framework FALSE POSITIVES: {len(ids_fp_ips)} IP")
    for ip in sorted(ids_fp_ips):
        action = "BLOCKED" if ip in ids_blocked else "MONITORED"
        chroma_events = get_chroma_events(ip, collection)
        raw_logs = get_sqlite_logs(ip, sqlite_conn, limit=10)
        access_logs = get_access_log_lines(ip, args.log_file, limit=10)

        also_in_wazuh = ip in wazuh_detected
        wazuh_action = None
        if ip in wazuh_blocked:
            wazuh_action = "BLOCKED"
        elif ip in wazuh_monitored:
            wazuh_action = "MONITORED"

        entry = {
            "ip": ip,
            "ids_action": action,
            "wazuh_also_flagged": also_in_wazuh,
            "wazuh_action": wazuh_action,
            "chroma_descriptions": chroma_events,
            "raw_logs_sample": raw_logs[:5],
            "access_log_sample": access_logs[:5],
        }
        fp_analysis.append(entry)

        desc_preview = chroma_events[0]["description"][:120] if chroma_events else "N/A"
        print(f"   {action:>9} | {ip:<20} | wazuh={wazuh_action or 'CLEAN':<9} | {desc_preview}")

    # ================================================================
    # 4. IDS Framework — FALSE NEGATIVES (пропущені атаки)
    # ================================================================
    ids_fn_ips = injected_ips - ids_detected
    wazuh_fn_ips = injected_ips - wazuh_detected

    fn_analysis = []
    print(f"\n🟡 IDS Framework FALSE NEGATIVES: {len(ids_fn_ips)} IP")
    for ip in sorted(ids_fn_ips):
        detail = attack_details.get(ip, {})
        cat = detail.get("category", "unknown")
        label = detail.get("label", "Unknown")
        log_count = detail.get("log_count", 0)

        wazuh_caught = ip in wazuh_detected
        wazuh_action = None
        if ip in wazuh_blocked:
            wazuh_action = "BLOCKED"
        elif ip in wazuh_monitored:
            wazuh_action = "MONITORED"

        access_logs = get_access_log_lines(ip, args.log_file, limit=10)
        chroma_events = get_chroma_events(ip, collection)

        entry = {
            "ip": ip,
            "attack_category": cat,
            "attack_label": label,
            "log_count": log_count,
            "wazuh_caught": wazuh_caught,
            "wazuh_action": wazuh_action,
            "chroma_descriptions": chroma_events,
            "access_log_sample": access_logs[:5],
        }
        fn_analysis.append(entry)

        print(f"   ❌ {ip:<20} | {label:<40} | {log_count} logs | wazuh={wazuh_action or 'MISSED'}")

    # ================================================================
    # 5. TRUE POSITIVES — якість блокування/моніторингу
    # ================================================================
    ids_tp_ips = ids_detected & injected_ips
    tp_analysis = []
    blocked_correctly = 0
    monitored_correctly = 0
    only_monitored = 0

    print(f"\n🟢 IDS Framework TRUE POSITIVES: {len(ids_tp_ips)} IP")
    for ip in sorted(ids_tp_ips):
        detail = attack_details.get(ip, {})
        cat = detail.get("category", "unknown")
        label = detail.get("label", "Unknown")

        was_blocked = ip in ids_blocked
        was_monitored = ip in ids_monitored
        action_taken = "BLOCKED+MONITORED" if (was_blocked and was_monitored) else ("BLOCKED" if was_blocked else "MONITORED")

        chroma_events = get_chroma_events(ip, collection)

        if was_blocked:
            blocked_correctly += 1
        if was_monitored and not was_blocked:
            only_monitored += 1
        if was_monitored:
            monitored_correctly += 1

        entry = {
            "ip": ip,
            "attack_category": cat,
            "attack_label": label,
            "ids_action": action_taken,
            "chroma_descriptions": chroma_events,
        }
        tp_analysis.append(entry)

    print(f"   🛡️  Заблоковано:            {blocked_correctly}")
    print(f"   🔍 Тільки промоніторено:    {only_monitored}")
    print(f"   📝 Промоніторено (всього):  {monitored_correctly}")

    # ================================================================
    # 6. Wazuh FALSE POSITIVES
    # ================================================================
    wazuh_fp_analysis = []
    print(f"\n🔴 Wazuh SIEM FALSE POSITIVES: {len(wazuh_fp_ips)} IP")
    for ip in sorted(wazuh_fp_ips):
        action = "BLOCKED" if ip in wazuh_blocked else "MONITORED"
        also_in_ids = ip in ids_detected
        ids_action = None
        if ip in ids_blocked:
            ids_action = "BLOCKED"
        elif ip in ids_monitored:
            ids_action = "MONITORED"

        access_logs = get_access_log_lines(ip, args.log_file, limit=5)

        entry = {
            "ip": ip,
            "wazuh_action": action,
            "ids_also_flagged": also_in_ids,
            "ids_action": ids_action,
            "access_log_sample": access_logs[:3],
        }
        wazuh_fp_analysis.append(entry)

    # ================================================================
    # 7. Wazuh FALSE NEGATIVES
    # ================================================================
    wazuh_fn_analysis = []
    print(f"\n🟡 Wazuh SIEM FALSE NEGATIVES: {len(wazuh_fn_ips)} IP")
    for ip in sorted(wazuh_fn_ips):
        detail = attack_details.get(ip, {})
        cat = detail.get("category", "unknown")
        label = detail.get("label", "Unknown")
        log_count = detail.get("log_count", 0)
        ids_caught = ip in ids_detected
        ids_action = None
        if ip in ids_blocked:
            ids_action = "BLOCKED"
        elif ip in ids_monitored:
            ids_action = "MONITORED"

        entry = {
            "ip": ip,
            "attack_category": cat,
            "attack_label": label,
            "log_count": log_count,
            "ids_caught": ids_caught,
            "ids_action": ids_action,
        }
        wazuh_fn_analysis.append(entry)
        print(f"   ❌ {ip:<20} | {label:<40} | {log_count} logs | ids={ids_action or 'MISSED'}")

    # ================================================================
    # 8. Перекриття помилок (IP де обидві системи помилилися)
    # ================================================================
    both_fp = ids_fp_ips & wazuh_fp_ips
    both_fn = ids_fn_ips & wazuh_fn_ips
    ids_unique_fp = ids_fp_ips - wazuh_fp_ips
    wazuh_unique_fp = wazuh_fp_ips - ids_fp_ips
    ids_unique_fn = ids_fn_ips - wazuh_fn_ips
    wazuh_unique_fn = wazuh_fn_ips - ids_fn_ips

    # ================================================================
    # 9. Per-category порівняльний аналіз
    # ================================================================
    categories_comparison = {}
    for cat_key, cat_info in truth.get("categories", {}).items():
        cat_ips = set(cat_info["ips"])

        ids_cat_detected = len(ids_detected & cat_ips)
        ids_cat_blocked = len(ids_blocked & cat_ips)
        ids_cat_monitored = len(ids_monitored & cat_ips)

        wazuh_cat_detected = len(wazuh_detected & cat_ips)
        wazuh_cat_blocked = len(wazuh_blocked & cat_ips)
        wazuh_cat_monitored = len(wazuh_monitored & cat_ips)

        categories_comparison[cat_key] = {
            "label": cat_info["label"],
            "total": len(cat_ips),
            "ids": {
                "detected": ids_cat_detected,
                "blocked": ids_cat_blocked,
                "monitored": ids_cat_monitored,
                "rate": round(ids_cat_detected / len(cat_ips), 4) if cat_ips else 0,
            },
            "wazuh": {
                "detected": wazuh_cat_detected,
                "blocked": wazuh_cat_blocked,
                "monitored": wazuh_cat_monitored,
                "rate": round(wazuh_cat_detected / len(cat_ips), 4) if cat_ips else 0,
            },
        }

    # ================================================================
    # 10. Збірний звіт
    # ================================================================
    report = {
        "timestamp": __import__("time").strftime("%Y-%m-%dT%H:%M:%S"),
        "summary": {
            "ids_framework": {
                "execution_time_sec": ids_data.get("execution_time_sec"),
                "speed_lines_per_sec": ids_data.get("speed_lines_per_sec"),
                "total_overtake_sec": ids_data.get("total_overtake_sec"),
                "TP": ids_data["metrics"]["TP"],
                "FP": ids_data["metrics"]["FP"],
                "FN": ids_data["metrics"]["FN"],
                "TN": ids_data["metrics"]["TN"],
                "precision": ids_data["metrics"]["precision"],
                "recall": ids_data["metrics"]["recall"],
                "f1_score": ids_data["metrics"]["f1_score"],
                "event_level": ids_data.get("event_level"),
                "response_level": ids_data.get("response_level"),
                "quality_flags": ids_data.get("quality_flags"),
                "operational_findings_count": len(ids_data.get("operational_findings", [])),
                "security_action_rejections_count": len(ids_data.get("security_action_rejections", [])),
                "total_blocked": len(ids_blocked),
                "total_monitored": len(ids_monitored),
            },
            "wazuh_siem": {
                "execution_time_sec": wazuh_data.get("execution_time_sec"),
                "speed_lines_per_sec": wazuh_data.get("speed_lines_per_sec"),
                "valid_run": wazuh_data.get("valid_run", True),
                "web_alert_count": wazuh_data.get("web_alert_count"),
                "non_web_alert_count": wazuh_data.get("non_web_alert_count"),
                "TP": wazuh_data["metrics"]["TP"],
                "FP": wazuh_data["metrics"]["FP"],
                "FN": wazuh_data["metrics"]["FN"],
                "TN": wazuh_data["metrics"]["TN"],
                "precision": wazuh_data["metrics"]["precision"],
                "recall": wazuh_data["metrics"]["recall"],
                "f1_score": wazuh_data["metrics"]["f1_score"],
                "event_level": wazuh_data.get("event_level"),
                "response_level": wazuh_data.get("response_level"),
                "quality_flags": wazuh_data.get("quality_flags"),
                "total_blocked": len(wazuh_blocked),
                "total_monitored": len(wazuh_monitored),
            },
        },
        "error_overlap": {
            "both_false_positive": sorted(both_fp),
            "both_false_negative": sorted(both_fn),
            "ids_unique_fp_count": len(ids_unique_fp),
            "wazuh_unique_fp_count": len(wazuh_unique_fp),
            "ids_unique_fn_count": len(ids_unique_fn),
            "wazuh_unique_fn_count": len(wazuh_unique_fn),
        },
        "per_category_comparison": categories_comparison,
        "ids_false_positives": fp_analysis,
        "ids_false_negatives": fn_analysis,
        "ids_true_positives": tp_analysis,
        "wazuh_false_positives": wazuh_fp_analysis,
        "wazuh_false_negatives": wazuh_fn_analysis,
    }

    os.makedirs(RESULTS_DIR, exist_ok=True)
    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)

    print(f"\n\n{'=' * 72}")
    print(f"  💾 Звіт збережено: {args.output}")
    print(f"{'=' * 72}")

    sqlite_conn.close()


if __name__ == "__main__":
    main()


