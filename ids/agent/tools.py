"""
Function Calling Tools — інструменти для Watchman.

Набір функцій, які Gemini Agent викликає через Function Calling
для взаємодії з Historian DB та виконання блокувань чи записів.

Використовує ResilientClient для забезпечення надійної роботи
при запитах LLM-компресора через ротацію.
"""

import logging
import time
from ids import config
from google.genai import types
from comparison.metrics import (
    extract_ip_entities,
    is_operational_finding,
    is_valid_ip_entity,
)
from ids.preprocessing.sanitizer import AdvancedSanitizer

# =====================================================================
# Глобальні екземпляри (зв'язуються в main.py / watchman.py)
# =====================================================================
logger = logging.getLogger("ids_framework.tools")

# Змінюються на екземпляри об'єктів у точці входу через init_tools() / set_resilient_client()
_historian_db = None
_resilient_client = None  # ResilientClient з підтримкою ротації
_sanitizer = None  # AdvancedSanitizer для PII Masking перед хмарою
_response_policy = None
_current_decision_ts = None
_default_block_duration_sec = getattr(config, "DEFAULT_BLOCK_DURATION_SEC", 600)

BLOCKED_ENTITIES = set()  # Зберігає всі заблоковані IP / сутності
MONITORED_ENTITIES = set()  # Зберігає всі IP, які відправлені на моніторинг
OPERATIONAL_FINDINGS = []  # Non-intrusion findings: APP_BUG, SEO, bots, assets, etc.
SECURITY_ACTION_REJECTIONS = []  # Invalid/non-IP security tool calls rejected by policy.
TOOL_INSTRUMENTATION = {
    "historian_compression_attempts": 0,
    "historian_compression_successes": 0,
    "historian_compression_failures": 0,
    "historian_compression_latency_sec": 0.0,
}


def clear_tool_runtime_state() -> None:
    """Clears per-run tool instrumentation and non-security findings."""
    OPERATIONAL_FINDINGS.clear()
    SECURITY_ACTION_REJECTIONS.clear()
    TOOL_INSTRUMENTATION.update(
        {
            "historian_compression_attempts": 0,
            "historian_compression_successes": 0,
            "historian_compression_failures": 0,
            "historian_compression_latency_sec": 0.0,
        }
    )


def get_tool_runtime_report() -> dict:
    """Returns a JSON-serializable snapshot for experiment reports."""
    return {
        "operational_findings": list(OPERATIONAL_FINDINGS),
        "security_action_rejections": list(SECURITY_ACTION_REJECTIONS),
        "tool_instrumentation": {
            **TOOL_INSTRUMENTATION,
            "historian_compression_latency_sec": round(
                TOOL_INSTRUMENTATION["historian_compression_latency_sec"], 4
            ),
        },
    }


def _decision_iso() -> str | None:
    return _current_decision_ts.isoformat() if _current_decision_ts else None


def _record_operational_finding(entity_id: str, description: str, reason: str) -> None:
    OPERATIONAL_FINDINGS.append(
        {
            "entity_id": entity_id,
            "description": description,
            "reason": reason,
            "decision_ts": _decision_iso(),
        }
    )


def _record_action_rejection(entity_id: str, action: str, reason: str, detail: str) -> None:
    SECURITY_ACTION_REJECTIONS.append(
        {
            "entity_id": entity_id,
            "action": action,
            "reason": reason,
            "detail": detail,
            "decision_ts": _decision_iso(),
        }
    )


def _target_ips_for_action(entity_id: str) -> list[str]:
    if is_valid_ip_entity(entity_id):
        return [entity_id.strip()]
    return extract_ip_entities(entity_id)


def init_tools(historian_db) -> None:
    """
    Зв'язує інструменти баз із глобальним станом.

    Args:
        historian_db: Екземпляр HistorianDB для збереження подій.
    """
    global _historian_db, _sanitizer
    _historian_db = historian_db

    # Ініціалізуємо Sanitizer для PII Masking при стисненні історії
    _sanitizer = AdvancedSanitizer(
        enabled=config.SANITIZE_BEFORE_CLOUD,
        verbose=config.SANITIZE_VERBOSE,
    )


def set_resilient_client(client) -> None:
    """
    Встановлює ResilientClient всередині інструментів Watchman.

    Args:
        client: Екземпляр ResilientClient з підключеною логікою обходу.
    """
    global _resilient_client
    _resilient_client = client


def set_response_policy(policy) -> None:
    """Registers a shared replay/suppression policy for benchmark/simulation runs."""
    global _response_policy
    _response_policy = policy


def clear_response_policy() -> None:
    """Detaches replay/suppression state from tools."""
    global _response_policy
    _response_policy = None


def set_decision_timestamp(decision_ts) -> None:
    """Sets the logical decision timestamp for tool calls inside the current window."""
    global _current_decision_ts
    _current_decision_ts = decision_ts


def clear_decision_timestamp() -> None:
    """Clears the logical decision timestamp after a window is processed."""
    global _current_decision_ts
    _current_decision_ts = None


def set_default_block_duration(duration_sec: int | None) -> None:
    """Sets default block duration used when the model does not pass duration explicitly."""
    global _default_block_duration_sec
    _default_block_duration_sec = duration_sec


# =====================================================================
# Локальне злиття інцидентів (Recursive Summarization)
# =====================================================================
def _trigger_compression_if_needed(entity_id: str) -> None:
    """
    Перевіряє, чи накопичилося декілька записів від Watchman.
    Якщо так – об'єднує їх разом з попереднім резюме Historian та 19 останніми
    сирими логами у нове єдине резюме.

    Ключові гарантії:
    - Якщо існує попереднє historian_summary для цієї IP, воно ОБОВ'ЯЗКОВО
      включається в контекст генерації нового summary (забезпечує наступність).
    - Нове summary замінює старе (1 summary на IP максимум).
    - Сирі логи (raw_log) НЕ видаляються — їх ліміт контролює enforce_quota.
    """
    events = _historian_db.get_raw_events(entity_id)
    if not events or not events.get("documents"):
        return

    paired = list(zip(events["ids"], events["documents"], events["metadatas"]))
    
    w_notes = [x for x in paired if x[2].get("event_type") == "watchman_note"]
    h_summaries = [x for x in paired if x[2].get("event_type") == "historian_summary"]

    # Згідно з правилами, можемо тримати 1 Watchman note і 1 Historian summary.
    # Якщо Watchman залишив > 1 нотатки (наприклад, у різних батчах), треба їх стиснути.
    if len(w_notes) < 2:
        return

    logger.info(
        f"🔄 [Historian] Знайдено {len(w_notes)} нотаток Watchman для {entity_id}. Запуск стиснення..."
    )

    # --- Збираємо повний контекст для генерації нового summary ---

    # 1. Попереднє summary (якщо є) — ОБОВ'ЯЗКОВО в контекст
    previous_summary_text = ""
    if h_summaries:
        h_summaries.sort(key=lambda x: x[2].get("timestamp", ""))
        latest_summary = h_summaries[-1]  # Найновіше summary
        previous_summary_text = (
            f"=== ПОПЕРЕДНЄ РЕЗЮМЕ (від {latest_summary[2].get('timestamp', 'N/A')}) ===\n"
            f"{latest_summary[1]}\n"
            f"=== КІНЕЦЬ ПОПЕРЕДНЬОГО РЕЗЮМЕ ===\n\n"
        )

    # 2. Нотатки Watchman (будуть стиснуті)
    w_notes.sort(key=lambda x: x[2].get("timestamp", ""))
    watchman_text = "\n".join(
        [f"- {meta['timestamp']} (watchman_note): {doc}" for _, doc, meta in w_notes]
    )

    # 3. Останні 19 сирих логів з SQLite (для контексту поведінки)
    raw_logs_text = ""
    cursor = _historian_db.sqlite_conn.execute(
        "SELECT timestamp, log FROM raw_logs WHERE entity_id = ? ORDER BY timestamp DESC LIMIT 19",
        (entity_id,)
    )
    raw_rows = cursor.fetchall()
    if raw_rows:
        raw_rows.reverse()  # Хронологічний порядок
        raw_lines = [f"- {row[0]}: {row[1]}" for row in raw_rows]
        raw_logs_text = (
            f"\n\n=== ОСТАННІ {len(raw_rows)} СИРИХ ЛОГІВ ===\n"
            + "\n".join(raw_lines)
            + "\n=== КІНЕЦЬ СИРИХ ЛОГІВ ==="
        )

    prompt = (
        f"{config.COMPRESSOR_PROMPT}\n"
        "З наведеної нижче інформації створи єдине оновлене резюме Historian "
        "щодо цієї сутності. Якщо є попереднє резюме — використай його як базу "
        "та доповни новими висновками. Опиши тільки висновки про поведінку без повторень.\n\n"
        f"{previous_summary_text}"
        f"Нові висновки Watchman для {entity_id}:\n{watchman_text}"
        f"{raw_logs_text}"
    )

    if _resilient_client:
        compression_start = time.time()
        TOOL_INSTRUMENTATION["historian_compression_attempts"] += 1
        # PII Masking — санітизація перед відправкою історії в хмару
        if _sanitizer:
            prompt, san_report = _sanitizer.sanitize(prompt)
            if san_report.pii_found:
                logger.info(
                    f"   🛡️ PII Masking (compression): "
                    f"замасковано {san_report.total_masked} сутностей"
                )

        try:
            # Конфігурація для Historian
            thinking_config = None
            if getattr(config, "HISTORIAN_THINKING_LEVEL", None):
                thinking_config = types.ThinkingConfig(
                    include_thoughts=False,
                    thinking_level=config.HISTORIAN_THINKING_LEVEL,
                )
            
            gen_config = types.GenerateContentConfig(
                temperature=getattr(config, "HISTORIAN_TEMPERATURE", getattr(config, "TEMPERATURE", 0.2)),
                thinking_config=thinking_config,
                automatic_function_calling=types.AutomaticFunctionCallingConfig(disable=True),
            )

            # ResilientClient автоматично зробить кілька спроб при помилках
            response = _resilient_client.generate_content(
                model=getattr(config, "HISTORIAN_MODEL_NAME", config.MODEL_NAME),
                contents=prompt,
                config=gen_config,
                custom_rmp_limit=getattr(config, "HISTORIAN_RMP_LIMIT", getattr(config, "RMP_LIMIT", 0)),
            )
            summary = (response.text or "").strip()

            # Видаляємо ВСІ старі нотатки Watchman та ВСІ старі summary
            ids_to_delete = [id_ for id_, _, _ in w_notes]
            ids_to_delete.extend([id_ for id_, _, _ in h_summaries])
            _historian_db.delete_events(ids_to_delete)

            # Додаємо нове єдине резюме Historian (замінює старе)
            _historian_db.add_event(entity_id, summary, event_type="historian_summary")
            
            had_previous = "з урахуванням попереднього" if h_summaries else "перше"
            logger.info(
                f"   ✓ Стиснуто {len(w_notes)} нотаток Watchman у 1 зведення ({had_previous})"
            )
            logger.debug(f"   Historian summary: {summary}")
            TOOL_INSTRUMENTATION["historian_compression_successes"] += 1

        except Exception as e:
            TOOL_INSTRUMENTATION["historian_compression_failures"] += 1
            logger.error(f"❌ Помилка стиснення: {e}")
            try:
                fallback_parts = [doc for _, doc, _ in w_notes[-3:]]
                fallback_summary = (
                    "[РЕЗЮМЕ][FALLBACK] LLM-compression недоступний; "
                    "локально збережено стислий профіль з останніх нотаток Watchman: "
                    + " | ".join(part[:280] for part in fallback_parts)
                )
                ids_to_delete = [id_ for id_, _, _ in w_notes]
                ids_to_delete.extend([id_ for id_, _, _ in h_summaries])
                _historian_db.delete_events(ids_to_delete)
                _historian_db.add_event(
                    entity_id,
                    fallback_summary,
                    event_type="historian_summary",
                )
                logger.info("   ✓ Створено локальний fallback summary без LLM.")
            except Exception as fallback_error:
                logger.error(f"❌ Помилка fallback compression: {fallback_error}")
        finally:
            TOOL_INSTRUMENTATION["historian_compression_latency_sec"] += (
                time.time() - compression_start
            )


# =====================================================================
# Інструменти аналітичної моделі (Function Calling)
# =====================================================================
def query_historian(entity_id: str) -> str:
    """
    Отримує історію активності сутності (IP-адреса, ім'я користувача, ID сесії).
    Корисно до запитів для отримання відфільтрованої інформації щодо її минулого.
    """
    logger.info(f"🔍 query_historian({entity_id})")
    result = _historian_db.get_history(entity_id)
    logger.debug(f"query_historian result: {result[:200]}")
    return result


def search_similar_anomalies(description: str) -> str:
    """
    Шукає подібні описи у Vector DB на основі опису, який ви досліджуєте.
    Корисно до запитів, щоб дізнатися, чи бачила вже система подібні атаки/збої раніше.
    """
    logger.info(
        f"🔍 search_similar_anomalies({description[:50]}...)"
    )
    result = _historian_db.search_similar(description)
    logger.debug(f"search_similar result: {result[:200]}")
    return result


def record_incident(entity_id: str, description: str) -> str:
    """
    Записує виявлену або підтверджену аномальну поведінку в історію бази Historian.
    """
    logger.warning(f"📝 INCIDENT: {entity_id} — {description}")
    target_ips = _target_ips_for_action(entity_id)

    if is_operational_finding(entity_id, description):
        storage_entity = entity_id.strip() if entity_id else "SYSTEM"
        _historian_db.add_event(storage_entity, description)
        _record_operational_finding(storage_entity, description, "operational_finding")
        _trigger_compression_if_needed(storage_entity)
        return "Збережено як operational_finding; intrusion metrics не змінено."

    if not target_ips:
        _record_action_rejection(
            entity_id,
            "record_incident",
            "invalid_entity_id",
            "record_incident requires one valid IP or a parseable list of IPs",
        )
        return "Відхилено: entity_id не містить валідної IP-адреси."

    for target_ip in target_ips:
        MONITORED_ENTITIES.add(target_ip)
        _historian_db.add_event(target_ip, description)

        if _response_policy:
            _response_policy.monitor(
                target_ip,
                decision_ts=_current_decision_ts,
                source="ids",
                description=description,
            )

        # Після запису перевіряємо, чи не час стиснути історію цієї сутності
        _trigger_compression_if_needed(target_ip)

    if len(target_ips) > 1:
        return f"Успішно збережено для {len(target_ips)} IP у Vector DB."
    return "Успішно збережено у Vector DB."


def block_entity(entity_id: str, reason: str, duration_sec: int | None = None) -> str:
    """
    Блокує шкідливу сутність (IP, користувача, тощо тощо).
    Викликає захисні дії фаєрволу з відповідним логом.
    """
    target_ips = _target_ips_for_action(entity_id)
    if not target_ips:
        _record_action_rejection(
            entity_id,
            "block_entity",
            "invalid_entity_id",
            "block_entity accepts only valid IP entities",
        )
        logger.warning(
            f"⛔ BLOCK rejected for invalid entity_id={entity_id!r}. Reason: {reason}"
        )
        return "Відхилено: block_entity потребує валідну IP-адресу."

    if getattr(config, "ENFORCE_FIXED_BLOCK_DURATION", False):
        duration_sec = _default_block_duration_sec
    elif duration_sec is None:
        duration_sec = _default_block_duration_sec

    for target_ip in target_ips:
        BLOCKED_ENTITIES.add(target_ip)
        duration_suffix = f" | Тривалість: {duration_sec}с" if duration_sec is not None else ""
        logger.critical(f"🛡️ BLOCK: {target_ip} | Причина: {reason}{duration_suffix}")

        # Реєструємо факт блокування в базі історії
        block_description = f"БЛОКУВАННЯ (IP заблоковано). Причина: {reason}"
        if duration_sec is not None:
            block_description += f". Тривалість: {duration_sec}с"
        _historian_db.add_event(target_ip, block_description)

        if _response_policy:
            _response_policy.block(
                target_ip,
                decision_ts=_current_decision_ts,
                duration_sec=duration_sec,
                source="ids",
                reason=reason,
            )

        # Вичищаємо лише активний in-memory state, але не forensic trail у БД.
        try:
            from ids.preprocessing.log_processor import evict_entity_state
            evict_entity_state(target_ip)
        except Exception:
            pass

        _trigger_compression_if_needed(target_ip)

    if len(target_ips) > 1:
        return f"Успіх: заблоковано {len(target_ips)} IP."
    return f"Успіх: {target_ips[0]} заблоковано."


# Список інструментів для передачі в WatchmanAgent
ALL_TOOLS = [query_historian, search_similar_anomalies, record_incident, block_entity]


