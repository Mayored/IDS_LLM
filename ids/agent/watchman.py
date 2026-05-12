"""
The Watchman — Модуль-Аналітик (Threat Detection Module).

LLM Agent на базі Gemini 3.0 для аналізу стиснутих батчів логів,
виявлення загроз та автономного реагування через Function Calling.

Архітектура "Persistent Session, Clean Context":
  • Один чат-сесія живе весь час → KV cache для system prompt та tools
  • Після кожного батчу чат пересоздається → старі логи НЕ накопичуються
  • Контекст завжди маленький: system_prompt + лише поточний батч
  • Довгострокова пам'ять → Historian DB (ChromaDB), доступна через tools

Використовує ResilientClient для централізованої обробки помилок
та ротації API ключів (429/5xx) в одному місці.
"""

import hashlib
import json
import os
import time
import logging

from google.genai import types

from ids import config
from ids.infrastructure.key_rotator import KeyRotator, KeyExhaustedError, ResilientClient
from ids.agent.tools import ALL_TOOLS, set_resilient_client
from ids.preprocessing.sanitizer import AdvancedSanitizer

logger = logging.getLogger("ids_framework.watchman")


class WatchmanAgent:
    """
    AI-агент кібербезпеки на базі Gemini 3.0.

    Persistent Session, Clean Context:
    - Чат-сесія зберігається між батчами (KV cache для швидких tool calls)
    - Після кожного аналізу чат пересоздається (контекст завжди чистий)
    - Вся довгострокова пам'ять — в Historian DB через tools
    """

    def __init__(self):
        try:
            rotator = KeyRotator()
        except ValueError as e:
            logger.critical(f"❌ Не вдалося ініціалізувати KeyRotator: {e}")
            exit(1)

        # Централізований клієнт з автоматичною ротацією ключів
        self.resilient_client = ResilientClient(rotator)

        # Safety settings
        safety_settings_list = [
            types.SafetySetting(category=cat, threshold=thresh)
            for cat, thresh in config.SAFETY_SETTINGS.items()
        ]

        # Thinking configuration
        thinking_config = None
        if config.THINKING_LEVEL:
            thinking_config = types.ThinkingConfig(
                include_thoughts=False,
                thinking_level=config.THINKING_LEVEL,
            )

        # Model configuration
        self.config = types.GenerateContentConfig(
            temperature=config.TEMPERATURE,
            system_instruction=config.SYSTEM_INSTRUCTION,
            safety_settings=safety_settings_list,
            thinking_config=thinking_config,
            tools=ALL_TOOLS,
            automatic_function_calling=types.AutomaticFunctionCallingConfig(disable=True),
        )

        # Передаємо ResilientClient у модуль tools
        set_resilient_client(self.resilient_client)

        # PII Sanitizer — маскує чутливі дані перед відправкою в хмару
        self.sanitizer = AdvancedSanitizer(
            enabled=config.SANITIZE_BEFORE_CLOUD,
            verbose=config.SANITIZE_VERBOSE,
        )

        # Лічильник оброблених батчів
        self.batches_processed = 0

        sanitizer_status = "ON" if config.SANITIZE_BEFORE_CLOUD else "OFF"
        logger.info(
            f"✅ Watchman Agent ініціалізовано "
            f"(модель: {config.MODEL_NAME}, "
            f"thinking: {config.THINKING_LEVEL}, PII Masking: {sanitizer_status})"
        )

    def _cache_fingerprint(self) -> str:
        payload = {
            "model": config.MODEL_NAME,
            "thinking": config.THINKING_LEVEL,
            "temperature": config.TEMPERATURE,
            "system_instruction_sha256": hashlib.sha256(
                config.SYSTEM_INSTRUCTION.encode("utf-8")
            ).hexdigest(),
        }
        return hashlib.sha256(
            json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")
        ).hexdigest()

    def _cache_key(self, sanitized_summary: str) -> str:
        payload = {
            "fingerprint": self._cache_fingerprint(),
            "summary_sha256": hashlib.sha256(
                sanitized_summary.encode("utf-8")
            ).hexdigest(),
        }
        return hashlib.sha256(
            json.dumps(payload, sort_keys=True).encode("utf-8")
        ).hexdigest()

    def _cache_path(self, cache_key: str) -> str:
        return os.path.join(config.LLM_CACHE_DIR, f"{cache_key}.json")

    def _load_cache(self, cache_key: str) -> dict | None:
        if not getattr(config, "ENABLE_LLM_RESPONSE_CACHE", False):
            return None
        path = self._cache_path(cache_key)
        if not os.path.exists(path):
            return None
        try:
            with open(path, "r", encoding="utf-8") as f:
                payload = json.load(f)
            self.resilient_client.stats["cache_hits"] += 1
            return payload
        except Exception as exc:
            logger.warning(f"Не вдалося прочитати LLM cache {path}: {exc}")
            return None

    def _store_cache(self, cache_key: str, actions: list[dict], final_text: str) -> None:
        if not getattr(config, "ENABLE_LLM_RESPONSE_CACHE", False):
            return
        try:
            os.makedirs(config.LLM_CACHE_DIR, exist_ok=True)
            payload = {
                "cache_key": cache_key,
                "fingerprint": self._cache_fingerprint(),
                "actions": actions,
                "final_text": final_text,
            }
            with open(self._cache_path(cache_key), "w", encoding="utf-8") as f:
                json.dump(payload, f, indent=2, ensure_ascii=False)
            self.resilient_client.stats["cache_writes"] += 1
        except Exception as exc:
            logger.warning(f"Не вдалося записати LLM cache: {exc}")

    @staticmethod
    def _jsonable_args(tool_args) -> dict:
        try:
            return json.loads(json.dumps(dict(tool_args), ensure_ascii=False))
        except Exception:
            return json.loads(json.dumps(tool_args, default=str, ensure_ascii=False))

    def _execute_tool_call(self, tool_name: str, tool_args: dict):
        func = next((t for t in ALL_TOOLS if t.__name__ == tool_name), None)
        if not func:
            return {"error": f"Tool {tool_name} not found"}
        return func(**tool_args)

    def _replay_cached_actions(self, actions: list[dict]) -> None:
        for action in actions:
            try:
                self._execute_tool_call(action["name"], action.get("args", {}))
            except Exception as exc:
                logger.warning(
                    f"Помилка replay cache action {action.get('name')}: {exc}"
                )

    def analyze(self, logs_summary: str) -> str:
        """
        Аналізує стиснутий батч логів за допомогою Manual Function Calling.

        Оскільки Automatic Function Calling (AFC) вимкнено, система самостійно
        ітерує через можливі виклики інструментів (до 5 ітерацій на батч).
        Це дозволяє здійснювати ротацію ключів безпосередньо між викликами 
        запобігаючи вичерпанню квот (rate limits) для окремих API-ключів.
        """
        # PII Masking — санітизація перед відправкою в хмару
        sanitized_summary, san_report = self.sanitizer.sanitize(logs_summary)
        if san_report.pii_found:
            logger.info(
                f"🛡️ PII Masking: замасковано {san_report.total_masked} "
                f"сутностей перед відправкою в Gemini"
            )

        prompt = (
            f"Ось новий стиснутий батч логів:\n\n{sanitized_summary}\n\nПроаналізуй і дій."
        )
        cache_key = self._cache_key(sanitized_summary)
        cached = self._load_cache(cache_key)
        if cached:
            self._replay_cached_actions(cached.get("actions", []))
            self.batches_processed += 1
            return cached.get("final_text") or "Статус: ОК"

        # Історія повідомлень (контекст тільки для поточного батчу)
        contents = [prompt]
        final_text = ""
        executed_actions = []

        max_global_attempts = config.MAX_API_RETRIES
        global_attempt = 0

        # Обмеження глибини рекурсії інструментів (запит -> виклик -> фінал)
        turn = 0
        while turn < 5:
            if global_attempt >= max_global_attempts:
                return "Не вдалося проаналізувати лог після кількох спроб через вичерпання квот."

            request_started = None
            try:
                # Відстежуємо кількість запитів і ротуємо ключ, якщо треба
                self.resilient_client.track_request()

                # Звертаємося напряму до raw_client, щоб уникнути подвійного retry циклу:
                # 1 свій retry тут в watchman і 1 в ResilientClient.generate_content
                request_started = time.time()
                response = self.resilient_client.raw_client.models.generate_content(
                    model=config.MODEL_NAME,
                    contents=contents,
                    config=self.config
                )
                self.resilient_client.record_model_latency(time.time() - request_started)
                self.resilient_client.mark_success()
                
            except Exception as e:
                if request_started is not None:
                    self.resilient_client.record_model_latency(time.time() - request_started)
                global_attempt += 1
                error_type = type(e).__name__
                # Централізована обробка помилок — вся логіка retry/rotate в ResilientClient
                if self.resilient_client.handle_api_error(e):
                    self.resilient_client.stats["retries"] += 1
                    # handle_api_error вже зробив sleep та/або rotate_key
                    logger.warning(
                        f"⚠️ [{error_type}] під час turn {turn+1}. "
                        f"Повторна спроба ({global_attempt}/{max_global_attempts})... "
                        f"Деталі: {e}"
                    )
                    continue  # Повторюємо цей самий turn з новим/тим самим ключем
                else:
                    # handle_api_error повернув False → або всі ключі вичерпані,
                    # або це невідома помилка (не 429/5xx/timeout)
                    if isinstance(e, KeyExhaustedError):
                        return "Усі ключі вичерпано."
                    logger.error(f"Невідновлювана API помилка: {error_type}: {e}")
                    return f"API Error: {e}"

            # Перехід до наступного етапу у разі успішної відповіді API

            # Додаємо поточну відповідь моделі до історії для збереження контекстного ланцюжка міркувань
            if response.candidates and response.candidates[0].content:
                contents.append(response.candidates[0].content)

            # Якщо модель попросила викликати функції
            if response.function_calls:
                function_responses = []
                for call in response.function_calls:
                    tool_name = call.name
                    tool_args = self._jsonable_args(call.args)

                    try:
                        result = self._execute_tool_call(tool_name, tool_args)
                        executed_actions.append({"name": tool_name, "args": tool_args})
                        function_responses.append(
                            types.Part.from_function_response(
                                name=tool_name,
                                response={"result": result}
                            )
                        )
                    except Exception as e:
                        function_responses.append(
                            types.Part.from_function_response(
                                name=tool_name, 
                                response={"error": str(e)}
                            )
                        )

                # Додаємо результати функцій як відповідь юзера
                contents.append(
                    types.Content(role="user", parts=function_responses)
                )

                # Перехід на наступну ітерацію циклу для обробки результатів виконаних функцій
                turn += 1
                continue
            else:
                # Функцій не викликано (або ланцюг закінчився) -> повертаємо текст
                final_text = response.text or "Статус: ОК"
                break

        self.batches_processed += 1
        self._store_cache(cache_key, executed_actions, final_text)
        return final_text


