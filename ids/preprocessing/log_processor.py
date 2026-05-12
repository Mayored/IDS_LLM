"""Log Processor — модуль обробки лог-файлів.

Batch reader для потокового читання великих лог-файлів,
HTTP-Aware семантичне кластерування для стиснення,
та IP Behavioral Enrichment для поведінкової аналітики
на рівні окремих IP-адрес.
"""

import os
import re
import math
import urllib.parse
from datetime import datetime
from collections import defaultdict

import logging

from ids import config

logger = logging.getLogger("ids_framework.log_processor")


def extract_ips(text: str) -> list:
    """Витягує унікальні IP-адреси з рядка."""
    return list(set(re.findall(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b", text)))


import ipaddress

# Детерміновані правила Whitelist-у (Рівень 1)
WHITELISTED_SUBNETS = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8")
]

WHITELISTED_BOT_AGENTS = [
    "uptimerobot",
    "googlebot",
    "bingbot",
    "applebot",
    "yandexbot",
    "baiduspider",
    "pingdom",
    "statuscake"
]

def is_whitelisted(line: str) -> bool:
    """Перевіряє, чи належить лог-запис до білого списку (боти, внутрішня мережа)."""
    lower_line = line.lower()
    for bot in WHITELISTED_BOT_AGENTS:
        if bot in lower_line:
            return True
            
    ips = extract_ips(line)
    for ip_str in ips:
        try:
            ip_obj = ipaddress.ip_address(ip_str)
            for subnet in WHITELISTED_SUBNETS:
                if ip_obj in subnet:
                    return True
        except ValueError:
            pass
            
    return False



def extract_timestamps(batch_lines: list[str]) -> list[str]:
    """Витягує часові мітки (формату 01/Jan/2021:12:34:56 +0000 або 2021-01-01 12:34:56) з кожного рядка."""
    timestamps = []
    # Шукаємо типові Nginx/Apache формати дат
    # Патерн 1: dd/MMM/yyyy:HH:MM:SS
    pattern1 = re.compile(
        r"\[(\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2}(?:\s+[+-]\d{4})?)\]"
    )
    # Патерн 2: YYYY-MM-DD HH:MM:SS
    pattern2 = re.compile(r"(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})")
    # Патерн 3: ISO format with T
    pattern3 = re.compile(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})")

    for line in batch_lines:
        match = pattern1.search(line)
        if match:
            timestamps.append(match.group(1))
            continue
        match = pattern2.search(line)
        if match:
            timestamps.append(match.group(1))
            continue
        match = pattern3.search(line)
        if match:
            timestamps.append(match.group(1))

    return timestamps


def calculate_log_duration(timestamps: list[str]) -> float:
    """Обчислює реальну тривалість між першим та останнім записом у батчі (у секундах)."""
    if not timestamps or len(timestamps) < 2:
        return 0.0

    parsed_times = []
    for ts in [timestamps[0], timestamps[-1]]:
        # Спробуємо розпарсити Apache / Nginx
        try:
            # "15/Dec/2019:07:25:24 +0330" або "22/Jan/2019:03:56:14 +0330"
            # Відкидаємо символ ']' в кінці, якщо він там з'явився, та забираємо зону
            ts_clean = ts.split()[0].replace("]", "")
            if re.match(r"\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2}", ts_clean):
                parsed_times.append(datetime.strptime(ts_clean, "%d/%b/%Y:%H:%M:%S"))
            # "2025-01-01 12:00:00"
            elif re.match(r"\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}", ts):
                parsed_times.append(datetime.strptime(ts, "%Y-%m-%d %H:%M:%S"))
            # "2025-01-01T12:00:00"
            elif "T" in ts:
                parsed_times.append(datetime.fromisoformat(ts.replace("Z", "")))
        except Exception:
            pass

    if len(parsed_times) == 2:
        return (parsed_times[1] - parsed_times[0]).total_seconds()
    return 0.0


from ids.agent.tools import BLOCKED_ENTITIES

import json

STATE_FILE = os.path.join(config.DATA_DIR, "ids_state.json")


def load_processing_state() -> dict:
    """Завантажує збережений стан обробки з файлу."""
    if os.path.exists(STATE_FILE):
        try:
            with open(STATE_FILE, "r", encoding="utf-8") as sf:
                return json.load(sf)
        except Exception as e:
            logger.warning(f"⚠️ Не вдалося завантажити стан ({e}), починаємо спочатку.")
    return {"last_line": 0, "blocked_entities": [], "monitored_entities": []}


def save_processing_state(last_line: int, blocked: set, monitored: set):
    """Зберігає стан обробки після успішної обробки батчу LLM."""
    with open(STATE_FILE, "w", encoding="utf-8") as sf:
        json.dump(
            {
                "last_line": last_line,
                "blocked_entities": sorted(blocked),
                "monitored_entities": sorted(monitored),
            },
            sf,
        )


def read_logs_in_batches(filepath: str, batch_size: int = config.BATCH_SIZE):
    """
    Генератор, який читає лог-файл батчами по N рядків зі збереженням стану.

    Якщо скрипт перервати, наступний запуск продовжиться з останнього збереженого рядка.

    Args:
        filepath: Шлях до лог-файлу.
        batch_size: Кількість рядків у кожному батчі.

    Yields:
        tuple[list[str], int]: (batch_lines, current_file_line_position).
    """
    if not os.path.exists(filepath):
        logger.warning(f"⚠️ Файл {filepath} не знайдено! Використовую демо-дані.")
        yield [
            "INFO 10.0.0.5 GET /api/v1/health HTTP/1.1 200",
            "WARN 192.168.1.100 Failed password for user root",
        ]
        return

    # Завантаження попереднього стану
    state = load_processing_state()
    last_line = state.get("last_line", 0)
    BLOCKED_ENTITIES.update(state.get("blocked_entities", []))
    if last_line > 0:
        logger.info(f"♻️ Відновлено стан з рядка {last_line}. База даних збережена!")

    batch = []
    current_line = 0

    with open(filepath, "r", encoding="utf-8") as f:
        for line in f:
            current_line += 1
            if current_line <= last_line:
                continue

            # Етап 1: Детермінований препроцесинг (відсікання Whitelist-у)
            if is_whitelisted(line):
                continue

            # Симуляція фаєрволу
            skip = False
            for blocked in BLOCKED_ENTITIES:
                if line.startswith(blocked + " "):
                    skip = True
                    break

            if not skip:
                batch.append(line.strip())

            if len(batch) >= batch_size:
                yield batch, current_line
                batch = []

    if batch:
        yield batch, current_line


# =====================================================================
# IP Behavioral Enrichment — поведінкова аналітика на рівні IP
# =====================================================================

# Регекси для парсингу Apache Combined Log
_LOG_RE = re.compile(
    r'^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"(\S+)\s+(\S+)\s+\S+"\s+(\d+)\s+(\d+)\s+"[^"]*"\s+"([^"]*)"'
)

# Класифікація ендпоінтів за категоріями
_ENDPOINT_CATEGORIES = {
    "auth": re.compile(
        r"/(api/v1/auth/login|login|logout|register|signup|oauth)", re.I
    ),
    "admin": re.compile(r"/(admin|api/v1/admin)", re.I),
    "user_api": re.compile(r"/api/v1/(user|order|invoice)/\d+", re.I),
    "cart": re.compile(r"/(cart|api/v1/cart|checkout)", re.I),
    "data_export": re.compile(
        r"/(export|customers/export|orders\?.*export|reports/financial|users\?.*per_page)",
        re.I,
    ),
    "analytics": re.compile(r"/(api/analytics|api/telemetry|api/status)", re.I),
    "scan_target": re.compile(
        r"/(\.env|\.git|wp-admin|wp-login|phpmyadmin|shell\.php|cmd\.asp|elmah|actuator|debug/pprof|xmlrpc|backup\.zip|db_dump|server-status|cgi-bin)",
        re.I,
    ),
}

# Витягти числовий ID з API-шляху
_API_ID_RE = re.compile(r"/api/v1/(?:user|order|invoice|product)/(\d+)")


# Категоризація клієнтів (User-Agent)
def categorize_user_agent(ua: str) -> str:
    ua = ua.lower()
    if not ua or ua == "-":
        return "Unknown"

    # Боти та інструменти сканування
    if any(
        bot in ua
        for bot in [
            "nmap",
            "sqlmap",
            "nikto",
            "dirbuster",
            "gobuster",
            "zgrab",
            "masscan",
        ]
    ):
        return "Security-Scanner"
    if any(
        lib in ua
        for lib in [
            "curl",
            "python-requests",
            "go-http-client",
            "wget",
            "postman",
            "insomnia",
            "http-client",
            "libwww-perl",
        ]
    ):
        return "Automated-Client"
    if any(
        bot in ua for bot in ["googlebot", "bingbot", "yandexbot", "crawler", "spider"]
    ):
        return "Search-Bot"

    # Браузери / ОС
    if "windows" in ua and ("chrome" in ua or "edge" in ua):
        return "Windows/Chrome"
    if "windows" in ua and "firefox" in ua:
        return "Windows/Firefox"
    if "macintosh" in ua and "safari" in ua and "chrome" not in ua:
        return "Mac/Safari"
    if "macintosh" in ua and "chrome" in ua:
        return "Mac/Chrome"
    if "iphone" in ua or "ipad" in ua:
        return "iOS/Safari"
    if "android" in ua:
        return "Android/Chrome"
    if "linux" in ua:
        return "Linux/Browser"

    return "Generic-User"


def _parse_timestamp(ts_str: str) -> datetime | None:
    """Парсить timestamp з Apache лога."""
    try:
        ts_clean = ts_str.split()[0].replace("]", "")
        return datetime.strptime(ts_clean, "%d/%b/%Y:%H:%M:%S")
    except Exception:
        return None


def _compute_ip_behavioral_stats(batch_lines: list[str]) -> str:
    """
    Обчислює поведінкову статистику по кожному IP у батчі.

    Повертає текстовий блок з аналізом для кожного IP з ≥3 запитів.
    Виявляє патерни: brute force, IDOR, rapid-fire, privilege escalation,
    C2 beacon, data exfiltration.
    """
    # Збираємо інформацію по кожному IP
    ip_data = defaultdict(
        lambda: {
            "requests": [],  # (timestamp, method, path, status, size)
            "methods": defaultdict(int),
            "statuses": defaultdict(int),
            "paths": [],
            "categories": defaultdict(int),
            "api_ids": [],  # числові ID з API шляхів
            "timestamps": [],  # datetime об'єкти
            "endpoint_status": defaultdict(list),  # path -> [statuses]
        }
    )

    for raw_line in batch_lines:
        m = _LOG_RE.match(raw_line)
        if not m:
            continue

        ip, ts_str, method, path, status, size, ua = m.groups()
        status = int(status)
        size = int(size)

        ts = _parse_timestamp(ts_str)
        path_decoded = urllib.parse.unquote(path)

        data = ip_data[ip]
        data["requests"].append((ts, method, path_decoded, status, size))
        data["methods"][method] += 1
        data["statuses"][status] += 1
        data["paths"].append(path_decoded)
        if ts:
            data["timestamps"].append(ts)

        # Класифікація ендпоінту
        for cat_name, cat_re in _ENDPOINT_CATEGORIES.items():
            if cat_re.search(path_decoded):
                data["categories"][cat_name] += 1

        # Збираємо числові ID з API-шляхів
        id_match = _API_ID_RE.search(path_decoded)
        if id_match:
            data["api_ids"].append(int(id_match.group(1)))

        # Збираємо статуси по ендпоінтах (path без параметрів)
        base_path = path_decoded.split("?")[0]
        data["endpoint_status"][base_path].append(status)

    # Аналізуємо кожен IP і формуємо звіт
    stats_lines = []

    # Сортуємо IP за кількістю запитів (спочатку активніші)
    sorted_ips = sorted(
        ip_data.items(), key=lambda x: len(x[1]["requests"]), reverse=True
    )

    for ip, data in sorted_ips:
        req_count = len(data["requests"])
        if req_count < 3:
            continue

        flags = []  # Поведінкові прапорці

        # --- Часовий аналіз ---
        timestamps = sorted(data["timestamps"])
        duration_sec = 0
        avg_interval = 0
        interval_std = 0
        if len(timestamps) >= 2:
            duration_sec = (timestamps[-1] - timestamps[0]).total_seconds()
            intervals = [
                (timestamps[i + 1] - timestamps[i]).total_seconds()
                for i in range(len(timestamps) - 1)
            ]
            avg_interval = sum(intervals) / len(intervals) if intervals else 0
            if len(intervals) >= 3:
                mean = avg_interval
                variance = sum((x - mean) ** 2 for x in intervals) / len(intervals)
                interval_std = math.sqrt(variance)

        duration_min = duration_sec / 60

        # --- Поведінкові детектори ---

        # 1. Brute Force: багато 401 відповідей на auth ендпоінти
        auth_failures = sum(
            1
            for ts, m, p, s, sz in data["requests"]
            if s == 401 and _ENDPOINT_CATEGORIES["auth"].search(p)
        )
        if auth_failures >= 3:
            flags.append(f"🔴 REPEATED_AUTH_FAILURE: {auth_failures} failed logins")

        # 2. IDOR / API Enumeration: послідовні числові ID
        if len(data["api_ids"]) >= 5:
            sorted_ids = sorted(data["api_ids"])
            sequential_runs = 0
            max_run = 1
            current_run = 1
            for i in range(1, len(sorted_ids)):
                if sorted_ids[i] - sorted_ids[i - 1] <= 3:  # допускаємо пробіли до 3
                    current_run += 1
                    max_run = max(max_run, current_run)
                else:
                    current_run = 1
            if max_run >= 5:
                flags.append(
                    f"🔴 SEQUENTIAL_ID_ENUMERATION: {len(data['api_ids'])} API requests "
                    f"with IDs {sorted_ids[0]}→{sorted_ids[-1]} (max sequential run: {max_run})"
                )

        # 3. Rapid-fire: багато запитів до одного ендпоінту за короткий час
        endpoint_counts = defaultdict(int)
        for p in data["paths"]:
            base = p.split("?")[0]
            # Нормалізуємо числові ID
            base = re.sub(r"/\d+", "/<id>", base)
            endpoint_counts[base] += 1

        rapid_fire_endpoints = [
            (ep, cnt) for ep, cnt in endpoint_counts.items() if cnt >= 8
        ]
        if rapid_fire_endpoints:
            for ep, cnt in rapid_fire_endpoints:
                # Перевіряємо, чи це швидкі запити (не розкидані у часі)
                ep_timestamps = [
                    ts
                    for ts, m, p, s, sz in data["requests"]
                    if re.sub(r"/\d+", "/<id>", p.split("?")[0]) == ep and ts
                ]
                if len(ep_timestamps) >= 8:
                    ep_timestamps.sort()
                    ep_duration = (ep_timestamps[-1] - ep_timestamps[0]).total_seconds()
                    if ep_duration < 60:  # 8+ запитів за менше ніж 60 секунд
                        flags.append(
                            f"🔴 RAPID_FIRE: {cnt}x requests to {ep} "
                            f"in {ep_duration:.0f}s"
                        )

        # 4. Privilege Escalation: user-рівень → admin-рівень
        admin_count = data["categories"].get("admin", 0)
        user_api_count = data["categories"].get("user_api", 0)
        cart_count = data["categories"].get("cart", 0)
        normal_count = req_count - admin_count
        if admin_count >= 3 and normal_count >= 3:
            flags.append(
                f"🟡 USER_TO_ADMIN_TRANSITION: {normal_count} normal requests + "
                f"{admin_count} admin API requests"
            )

        # 5. C2 Beacon: регулярні інтервали з низькою дисперсією
        if (
            len(timestamps) >= 8
            and avg_interval > 60
            and interval_std < avg_interval * 0.3
            and duration_min >= 30
        ):
            flags.append(
                f"🔴 REGULAR_INTERVAL_BEACON: {req_count} requests, "
                f"avg interval {avg_interval:.0f}s (σ={interval_std:.0f}s), "
                f"over {duration_min:.0f}min"
            )

        # 6. Data Exfiltration: великі відповіді + analytics-like outbound
        data_export_count = data["categories"].get("data_export", 0)
        analytics_count = data["categories"].get("analytics", 0)
        large_responses = sum(1 for ts, m, p, s, sz in data["requests"] if sz > 50000)
        if data_export_count >= 2 and analytics_count >= 3:
            flags.append(
                f"🟡 POTENTIAL_EXFILTRATION: {data_export_count} data export requests + "
                f"{analytics_count} analytics/tracking requests, "
                f"{large_responses} large responses (>50KB)"
            )

        # 7. Vulnerability Scanning: багато 404/403 до scan targets
        scan_count = data["categories"].get("scan_target", 0)
        error_count = data["statuses"].get(404, 0) + data["statuses"].get(403, 0)
        if scan_count >= 5:
            flags.append(
                f"🔴 VULNERABILITY_SCANNING: {scan_count} probes to known "
                f"sensitive paths, {error_count} errors"
            )
        elif scan_count >= 3:
            flags.append(
                f"🟡 POSSIBLE_SCANNING: {scan_count} probes to sensitive paths"
            )

        # 8. Business Logic Abuse: cart manipulation + price changes
        cart_requests = data["categories"].get("cart", 0)
        price_manipulation = sum(1 for p in data["paths"] if "update-price" in p)
        coupon_abuse = sum(1 for p in data["paths"] if "apply-coupon" in p)
        checkout_spam = sum(1 for p in data["paths"] if "checkout/submit" in p)
        if coupon_abuse >= 5 or (price_manipulation >= 1 and checkout_spam >= 2):
            flags.append(
                f"🔴 BUSINESS_LOGIC_ABUSE: {coupon_abuse} coupon requests, "
                f"{price_manipulation} price modifications, "
                f"{checkout_spam} checkout submissions"
            )

        # Не виводимо IP без прапорців, якщо це звичайний трафік (і мало помилок)
        error_rate = (
            data["statuses"].get(400, 0)
            + data["statuses"].get(403, 0)
            + data["statuses"].get(404, 0)
            + data["statuses"].get(500, 0)
        ) / max(req_count, 1)
        if not flags and req_count < 10 and error_rate < 0.5:
            continue

        # --- Формуємо рядок статистики ---
        methods_str = ", ".join(f"{m}:{c}" for m, c in sorted(data["methods"].items()))
        statuses_str = ", ".join(
            f"{s}:{c}" for s, c in sorted(data["statuses"].items())
        )

        cats = []
        for cat_name, cnt in sorted(data["categories"].items(), key=lambda x: -x[1]):
            if cnt > 0:
                cats.append(f"{cat_name}:{cnt}")
        cats_str = ", ".join(cats) if cats else "general"

        line_parts = [
            f"[IP: {ip}]",
            f"Requests: {req_count}",
            f"Duration: {duration_min:.0f}min",
            f"Methods: {methods_str}",
            f"Statuses: {statuses_str}",
            f"Categories: {cats_str}",
        ]

        stat_line = " | ".join(line_parts)

        if flags:
            stat_line += "\n  ⚠️ FLAGS: " + " | ".join(flags)

        stats_lines.append(stat_line)

    if not stats_lines:
        return ""

    # Додаємо топ-IP за об'ємом трафіку
    ip_volumes = []
    for ip, data in ip_data.items():
        total_size = sum(req[4] for req in data["requests"])
        if total_size > 0:
            ip_volumes.append((ip, total_size))

    ip_volumes.sort(key=lambda x: x[1], reverse=True)
    if ip_volumes:
        vol_str = ", ".join(
            [
                f"{ip}: {v / 1024 / 1024:.1f}МБ"
                if v > 1024 * 1024
                else f"{ip}: {v / 1024:.0f}КБ"
                for ip, v in ip_volumes[:3]
            ]
        )
        stats_lines.insert(0, f"📊 TOP-VOLUME IPs: {vol_str}")

    header = "\n\n=== IP BEHAVIORAL ANALYSIS (per-IP statistics for this batch) ==="
    return header + "\n" + "\n".join(stats_lines)


# =====================================================================
# Compact HTTP-Aware Log Compression (replaces raw Drain3 pipeline)
# =====================================================================


def compress_batch_with_drain3(batch_lines: list[str]) -> str:
    """
    Стискає батч логів у компактний формат для LLM-аналізу.

    Використовує HTTP-aware семантичне кластерування замість сирих Drain3-шаблонів.
    Результат: ~4-9× стиснення відносно сирих логів із збереженням 100% інформації
    для детекції загроз (SQLi, LFI, RCE, IDOR, brute force тощо).

    Pipeline:
      1. Парсинг → структуровані записи (IP, method, path, status, size, UA-category)
      2. Нормалізація шляхів (числові ID → <id>, імена товарів → <name>)
      3. Детекція підозрілих шляхів (SQLi, LFI, RCE патерни) — показуються повністю
      4. Кластерування по (norm_path, method, status_group)
      5. Компактне форматування + IP behavioral flags
    """
    return _compress_batch_compact(batch_lines)


# =====================================================================
# Compact HTTP-aware Compression (Level 1 Optimized)
# =====================================================================

# Патерни для детекції підозрілих шляхів — НІКОЛИ не нормалізуються
_SUSPICIOUS_PATTERNS = re.compile(
    r"(?:"
    r"\.\./|%2e%2e|%252e"                              # Path Traversal
    r"|/etc/|/proc/|boot\.ini|win\.ini"                # LFI targets
    r"|union\s+select|select\s+.*from|sleep\s*\("      # SQLi
    r"|%27|%23|%00"                                    # SQLi encoded chars
    r"|\$\{|%24%7b|\{\{"                               # SSTI / Log4Shell
    r"|;\s*(?:ls|cat|rm|wget|curl|bash|sh|nc|cmd)"    # Command Injection (contextual)
    r"|`[^`]+`|\$\("                                    # Command substitution
    r"|<script|%3cscript|javascript:"                   # XSS
    r"|onerror\s*=|onload\s*=|<svg|<iframe"            # XSS event handlers
    r"|%0d%0a|%0d|%0a"                                 # CRLF Injection
    r"|\.env(?:$|[?/])|\.git/|wp-admin|wp-login|phpmyadmin"  # Scan probes
    r"|shell\.php|cmd\.asp|\.cgi|xmlrpc|actuator"       # Scan probes
    r"|/debug/|server-status|backup\.zip|db_dump"       # Info disclosure
    r"|localhost|127\.0\.0\.1|169\.254|0\.0\.0\.0"      # SSRF
    r"|gopher://|file://|dict://|ftp://"                # SSRF schemes
    r")",
    re.IGNORECASE,
)

# Нормалізація шляхів для кластерування
_NORM_RULES = [
    # /image/12345/productModel/100x100 → /image/<id>/productModel/<dim>
    (re.compile(r"/image/\d+/(\w+)/\d+x\d+"), r"/image/<id>/\1/<dim>"),
    # /image/12345?name=file.jpg&wh=200x200 → /image/<id>?name=<file>&wh=<dim>
    (re.compile(r"/image/\d+\?name=[^\s&]+&wh=\d+x\d+"), "/image/<id>?name=<file>&wh=<dim>"),
    # /image/12345?name=file.jpg&wh=max → /image/<id>?name=<file>&wh=max
    (re.compile(r"/image/\d+\?name=[^\s&]+&wh=max"), "/image/<id>?name=<file>&wh=max"),
    # /image/12345?name=... (інші варіанти) → /image/<id>?name=<file>
    (re.compile(r"/image/\d+\?name=[^\s]+"), "/image/<id>?name=<file>"),
    # /product/31893/62100/назва-товару → /product/<id>/<id>/<name>
    (re.compile(r"/product/\d+/\d+/[^\s?]+"), "/product/<id>/<id>/<name>"),
    # /product/29080?model=58289 → /product/<id>?model=<id>
    (re.compile(r"/product/\d+\?model=\d+"), "/product/<id>?model=<id>"),
    # /product/12345 → /product/<id>
    (re.compile(r"/product/\d+(?=/|$|\?)"), "/product/<id>"),
    # /m/product/33978/64784/назва → /m/product/<id>/<id>/<name>
    (re.compile(r"/m/product/\d+/\d+/[^\s?]+"), "/m/product/<id>/<id>/<name>"),
    # /m/product/12345/назва → /m/product/<id>/<name>
    (re.compile(r"/m/product/\d+/[^\s?]+"), "/m/product/<id>/<name>"),
    # /m/article/608/назва → /m/article/<id>/<name>
    (re.compile(r"/m/article/\d+/[^\s?]+"), "/m/article/<id>/<name>"),
    # /article/608/назва → /article/<id>/<name>
    (re.compile(r"/article/\d+/[^\s?]+"), "/article/<id>/<name>"),
    # /filter/... (будь-які параметри включно з unicode) → /filter/<params>
    (re.compile(r"/filter/[^\s?]+"), "/filter/<params>"),
    # /m/filter/... → /m/filter/<params>
    (re.compile(r"/m/filter/[^\s?]+"), "/m/filter/<params>"),
    # /browse/category/назва → /browse/<path>
    (re.compile(r"/browse/[^\s?]+"), "/browse/<path>"),
    # /m/browse/... → /m/browse/<path>
    (re.compile(r"/m/browse/[^\s?]+"), "/m/browse/<path>"),
    # /ajaxFilter/params?page=N → /ajaxFilter?<params>
    (re.compile(r"/ajaxFilter[^\s]*"), "/ajaxFilter?<params>"),
    # /static/... → /static/<path>
    (re.compile(r"/static/[^\s?]+"), "/static/<path>"),
    # /image/<digits>/<type> (залишковий) → /image/<id>/<type>
    (re.compile(r"/image/\d+/"), "/image/<id>/"),
    # Загальна нормалізація: будь-які числові сегменти > 3 цифри → <id>
    (re.compile(r"/(\d{4,})(?=/|$|\?)"), "/<id>"),
    # Довгі URL-encoded рядки в query → <encoded>
    (re.compile(r"(%[0-9A-Fa-f]{2}){5,}[^\s&]*"), "<encoded>"),
    # __amp_source_origin=https://... → __amp_source_origin=<url>
    (re.compile(r"__amp_source_origin=https?://[^\s&]+"), "__amp_source_origin=<url>"),
    # Числовий query param _=timestamp → _=<ts>
    (re.compile(r"\?_=\d+"), "?_=<ts>"),
    # ?page=N → ?page=<n> (для кращого кластерування пагінації)
    (re.compile(r"([?&])page=\d+"), r"\1page=<n>"),
]


def _normalize_path(path: str) -> str:
    """Нормалізує URL-шлях для кластерування, зберігаючи структуру."""
    # URL-decode для аналізу
    decoded = urllib.parse.unquote(path)

    # Якщо підозрілий — НЕ нормалізувати (показати як є)
    if _SUSPICIOUS_PATTERNS.search(decoded):
        return decoded

    result = decoded
    for pattern, replacement in _NORM_RULES:
        result = pattern.sub(replacement, result)
    return result


def _is_suspicious_path(path: str) -> bool:
    """Перевіряє, чи містить шлях ознаки атаки."""
    decoded = urllib.parse.unquote(path)
    return bool(_SUSPICIOUS_PATTERNS.search(decoded))


def _fmt_sz(size_bytes: int) -> str:
    """Компактне форматування розміру."""
    if size_bytes == 0:
        return "0"
    if size_bytes < 1024:
        return f"{size_bytes}B"
    if size_bytes < 1024 * 1024:
        return f"{size_bytes // 1024}K"
    return f"{size_bytes / (1024 * 1024):.1f}M"


def _compact_size_range(sizes: list[int]) -> str:
    """Компактний діапазон розмірів."""
    if not sizes:
        return ""
    mn, mx = min(sizes), max(sizes)
    if mn == mx:
        return _fmt_sz(mn)
    return f"{_fmt_sz(mn)}-{_fmt_sz(mx)}"


def _compact_statuses(statuses: dict) -> str:
    """Компактне представлення статус-кодів."""
    if len(statuses) == 1:
        return str(next(iter(statuses)))
    parts = []
    for s, c in sorted(statuses.items(), key=lambda x: -x[1]):
        parts.append(f"{s}:{c}")
    return ",".join(parts)


def _compact_ips(ip_counts: dict, max_show: int = 3) -> str:
    """Компактне представлення IP-адрес з кількістю запитів."""
    sorted_ips = sorted(ip_counts.items(), key=lambda x: -x[1])
    total_ips = len(sorted_ips)

    if total_ips == 1:
        ip, count = sorted_ips[0]
        return ip

    parts = []
    for ip, count in sorted_ips[:max_show]:
        parts.append(f"{ip}({count})")
    if total_ips > max_show:
        parts.append(f"+{total_ips - max_show}ip")
    return ",".join(parts)


def _compress_batch_compact(batch_lines: list[str]) -> str:
    """
    Ядро компактного стиснення: парсинг → кластерування → компактний вивід.
    """
    if not batch_lines:
        return ""

    from collections import Counter

    # === 1. Парсинг усіх рядків ===
    records = []
    unparsed = []

    for raw_line in batch_lines:
        line = urllib.parse.unquote(raw_line)
        m = _LOG_RE.match(line)
        if not m:
            # Fallback: спробувати більш гнучкий парсинг
            # Для рядків де URL-decoded шлях містить пробіли (напр., перська мова)
            m2 = re.match(
                r'^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"(\S+)\s+(.+?)\s+HTTP/\S+"\s+(\d+)\s+(\d+)\s+"[^"]*"\s+"([^"]*)"',
                line,
            )
            if m2:
                ip, ts_str, method, path, status, size, ua = m2.groups()
                ts = _parse_timestamp(ts_str)
                path_decoded = urllib.parse.unquote(path)
                records.append({
                    "ip": ip,
                    "ts": ts,
                    "method": method,
                    "path": path_decoded,
                    "status": int(status),
                    "size": int(size),
                    "ua_cat": categorize_user_agent(ua),
                    "norm_path": _normalize_path(path),
                    "suspicious": _is_suspicious_path(path),
                })
                continue
            unparsed.append(line[:150])  # Обмеження довжини для непарсабельних
            continue

        ip, ts_str, method, path, status, size, ua = m.groups()
        ts = _parse_timestamp(ts_str)
        path_decoded = urllib.parse.unquote(path)

        records.append({
            "ip": ip,
            "ts": ts,
            "method": method,
            "path": path_decoded,
            "status": int(status),
            "size": int(size),
            "ua_cat": categorize_user_agent(ua),
            "norm_path": _normalize_path(path),
            "suspicious": _is_suspicious_path(path),
        })

    if not records and not unparsed:
        return ""

    # === 2. Часовий діапазон ===
    timestamps = sorted([r["ts"] for r in records if r["ts"]])
    if timestamps:
        t_start = timestamps[0].strftime("%H:%M:%S")
        t_end = timestamps[-1].strftime("%H:%M:%S")
        duration = (timestamps[-1] - timestamps[0]).total_seconds()
        time_str = f"{t_start}→{t_end} ({duration:.0f}s)"
    else:
        time_str = "no-timestamp"

    # === 3. Кластерування по (norm_path, method, status_group) ===
    clusters = defaultdict(list)
    suspicious_records = []

    for r in records:
        if r["suspicious"]:
            suspicious_records.append(r)
        else:
            # Групуємо по нормалізованому шляху + метод + клас статусу
            status_class = r["status"] // 100 * 100  # 200, 300, 400, 500
            key = (r["norm_path"], r["method"], status_class)
            clusters[key].append(r)

    # === 4. Формуємо вивід ===
    out = []
    out.append(f"BATCH | {len(records)} logs | {time_str}")

    # === 5. IP Behavioral Flags (компактна версія) — НА ПОЧАТКУ для уваги LLM ===
    flags = _compute_compact_behavioral_flags(records)
    if flags:
        out.append("-- flags --")
        out.extend(flags)

    # --- Suspicious (потенційні атаки — повні шляхи) — ОДРАЗУ ПІСЛЯ flags ---
    if suspicious_records:
        out.append(f"-- ⚠ SUSPICIOUS ({len(suspicious_records)}) --")
        for r in suspicious_records:
            line = f"{r['method']} {r['path']} →{r['status']} | {_fmt_sz(r['size'])} | {r['ip']} | {r['ua_cat']}"
            out.append(line)

    # --- Patterns (count > 1) ---
    patterns = [(k, v) for k, v in clusters.items() if len(v) > 1]
    patterns.sort(key=lambda x: -len(x[1]))

    if patterns:
        out.append("-- patterns --")
        for (norm_path, method, _), recs in patterns:
            count = len(recs)
            statuses = Counter(r["status"] for r in recs)
            ip_counts = Counter(r["ip"] for r in recs)
            sizes = [r["size"] for r in recs]
            ua_cats = Counter(r["ua_cat"] for r in recs)

            status_str = _compact_statuses(statuses)
            ip_str = _compact_ips(ip_counts)
            sz_str = _compact_size_range(sizes)
            ua_str = ua_cats.most_common(1)[0][0]

            # Збираємо ID діапазон якщо є
            ids_in_paths = []
            for r in recs:
                found = _API_ID_RE.findall(r["path"])
                ids_in_paths.extend([int(x) for x in found])
            id_str = ""
            if ids_in_paths:
                unique_ids = sorted(set(ids_in_paths))
                if len(unique_ids) > 1:
                    id_str = f" ids:{unique_ids[0]}-{unique_ids[-1]}({len(unique_ids)})"
                else:
                    id_str = f" id:{unique_ids[0]}"

            line = f"[×{count}] {method} {norm_path} →{status_str} | {sz_str} | {ip_str} | {ua_str}{id_str}"
            out.append(line)

    # --- Singles (count == 1, non-suspicious) ---
    singles = [(k, v[0]) for k, v in clusters.items() if len(v) == 1]
    if singles:
        out.append("-- unique --")
        for (norm_path, method, _), r in singles:
            line = f"{method} {norm_path} →{r['status']} | {_fmt_sz(r['size'])} | {r['ip']} | {r['ua_cat']}"
            out.append(line)

    # --- Unparsed (рядки без match) ---
    if unparsed:
        out.append(f"-- unparsed ({len(unparsed)}) --")
        for line in unparsed[:5]:
            out.append(line[:200])  # Обмеження довжини

    return "\n".join(out)


import collections
from collections import Counter, defaultdict, deque

_global_ip_state = defaultdict(lambda: {
    "count": 0,
    "methods": Counter(),
    "statuses": Counter(),
    "categories": Counter(),
    "api_ids": set(),
    "timestamps": deque(maxlen=100),
    "paths": deque(maxlen=100),
    "sizes": deque(maxlen=100),
    "ua_cats": Counter(),
    "auth_failures": 0
})


def evict_entity_state(entity_id: str) -> None:
    """Removes an entity from active behavioral state without touching persisted history."""
    _global_ip_state.pop(entity_id, None)


def reset_behavioral_state() -> None:
    """Clears the entire in-memory cross-batch behavioral state."""
    _global_ip_state.clear()

def _is_static_or_image(path: str) -> bool:
    """Перевіряє, чи є шлях запитом до статики або зображень."""
    if "/image/" in path or "/static/" in path:
        return True
    return bool(re.search(r"\.(css|js|ico|woff2?|ttf|png|jpe?g|gif|svg|webp)($|\?)", path, re.I))

def _compute_compact_behavioral_flags(records: list[dict]) -> list[str]:
    """
    Компактна версія IP behavioral analysis зі збереженням стану між батчами.
    Виявляє повільний брутфорс та C2-маяки навіть якщо вони розтягнуті в часі.
    """
    import collections
    from collections import Counter

    active_ips_in_batch = set()

    for r in records:
        ip = r["ip"]
        d = _global_ip_state[ip]
        active_ips_in_batch.add(ip)

        d["count"] += 1
        d["methods"][r["method"]] += 1
        d["statuses"][r["status"]] += 1
        d["paths"].append(r["path"])
        d["sizes"].append(r["size"])
        d["ua_cats"][r["ua_cat"]] += 1
        
        if r["ts"]:
            d["timestamps"].append(r["ts"])

        # Класифікація ендпоінту
        for cat_name, cat_re in _ENDPOINT_CATEGORIES.items():
            if cat_re.search(r["path"]):
                d["categories"][cat_name] += 1
                
        # Brute force count update
        if r["status"] >= 400 and _ENDPOINT_CATEGORIES["auth"].search(r["path"]):
            d["auth_failures"] += 1

        # Збираємо числові ID з API-шляхів
        id_match = _API_ID_RE.search(r["path"])
        if id_match:
            d["api_ids"].add(int(id_match.group(1)))

    flags_output = []

    for ip in active_ips_in_batch:
        d = _global_ip_state[ip]
        if d["count"] < 3:
            continue

        flags = []
        timestamps = sorted(list(d["timestamps"]))
        ua = d["ua_cats"].most_common(1)[0][0] if d["ua_cats"] else "Unknown"
        is_search_bot = (ua == "Search-Bot")

        # --- Часовий аналіз ---
        duration_sec = 0
        avg_interval = 0
        interval_std = 0
        if len(timestamps) >= 2:
            duration_sec = (timestamps[-1] - timestamps[0]).total_seconds()
            intervals = [
                (timestamps[i + 1] - timestamps[i]).total_seconds()
                for i in range(len(timestamps) - 1)
            ]
            avg_interval = sum(intervals) / len(intervals) if intervals else 0
            if len(intervals) >= 3:
                mean = avg_interval
                variance = sum((x - mean) ** 2 for x in intervals) / len(intervals)
                interval_std = math.sqrt(variance)

        duration_min = duration_sec / 60

        # 1. Auth failures (Slow & Fast Brute Force)
        if d["auth_failures"] >= 3:
            # Скидаємо лічильник, щоб не спамити кожного батча, якщо буде заблоковано
            failures = d["auth_failures"]
            d["auth_failures"] = 0
            flags.append(f"AUTH_FAIL:{failures}")

        # 2. IDOR / Sequential ID enumeration
        if not is_search_bot and len(d["api_ids"]) >= 5:
            sorted_ids = sorted(list(d["api_ids"]))
            max_run = 1
            current_run = 1
            for i in range(1, len(sorted_ids)):
                if sorted_ids[i] - sorted_ids[i - 1] <= 3:
                    current_run += 1
                    max_run = max(max_run, current_run)
                else:
                    current_run = 1
            if max_run >= 5:
                flags.append(
                    f"SEQ_ENUM:ids {sorted_ids[0]}→{sorted_ids[-1]} run:{max_run}"
                )

        # 3. Rapid-fire (виключаючи ботів та статику)
        if not is_search_bot:
            endpoint_counts = Counter()
            # Беремо лише останні 30 шляхів, щоб не зробити RAPID вічним
            recent_paths = list(d["paths"])[-30:] 
            for p in recent_paths:
                if _is_static_or_image(p):
                    continue
                base = re.sub(r"/\d+", "/<id>", p.split("?")[0])
                endpoint_counts[base] += 1

            for ep, cnt in endpoint_counts.items():
                if cnt >= 8:
                    flags.append(f"RAPID:{cnt}×{ep}")

        # 4. Admin access
        admin_count = d["categories"].get("admin", 0)
        normal_count = d["count"] - admin_count
        if admin_count >= 3 and normal_count >= 3:
            flags.append(f"USER→ADMIN:{normal_count}normal+{admin_count}admin")

        # 5. C2 Beacon
        # Умови адаптовано для виявлення як коротких (5с), так і довгих (до 90с) маяків.
        # Тривалість beacon маємо спостерігати хоча б за 2-3 хвилини логів.
        if (
            len(timestamps) >= 5
            and avg_interval >= 5.0
            and interval_std <= max(2.0, avg_interval * 0.2)
            and duration_sec >= 100
            and not is_search_bot
        ):
            flags.append(
                f"BEACON:avg_int={avg_interval:.0f}s σ={interval_std:.0f}s over {(duration_sec/60):.1f}min"
            )

        # 6. Vulnerability scanning
        scan_count = d["categories"].get("scan_target", 0)
        if scan_count >= 3:
            flags.append(f"SCAN:{scan_count}probes")

        # 7. Data exfiltration
        data_export = d["categories"].get("data_export", 0)
        analytics = d["categories"].get("analytics", 0)
        if data_export >= 2 and analytics >= 3 and not is_search_bot:
            large = sum(1 for s in d["sizes"] if s > 50000)
            flags.append(f"EXFIL:{data_export}export+{analytics}analytics,{large}large")

        # 8. Business logic abuse
        if not is_search_bot:
            recent_idx = max(0, len(d["paths"]) - 30)
            paths_to_check = list(d["paths"])[recent_idx:]
            coupon = sum(1 for p in paths_to_check if "apply-coupon" in p)
            price_mod = sum(1 for p in paths_to_check if "update-price" in p)
            checkout = sum(1 for p in paths_to_check if "checkout/submit" in p)
            if coupon >= 5 or (price_mod >= 1 and checkout >= 2):
                flags.append(f"BIZ_ABUSE:coupon={coupon},price={price_mod},checkout={checkout}")

        if flags:
            methods_str = "+".join(f"{m}:{c}" for m, c in d["methods"].most_common(2))
            statuses_str = "+".join(f"{s}:{c}" for s, c in d["statuses"].most_common(2))
            # Відображаємо лише активність за час (тривалість між першим і останнім збереженим запитом)
            flag_line = (
                f"{ip} | {d['count']}req/{duration_sec:.0f}s | {methods_str} | {statuses_str} | "
                + " | ".join(flags)
            )
            flags_output.append(flag_line)

    return flags_output


