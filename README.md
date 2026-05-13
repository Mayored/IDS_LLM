# 🛡️ IDS Framework — Чотирирівнева інтелектуальна система виявлення вторгнень

> **Програмний комплекс магістерської дисертації**  
> *«Інтелектуальна система виявлення вторгнень на основі великих мовних моделей»*

Система нового покоління для виявлення та реагування на кіберзагрози у реальному часі, що поєднує детерміноване попереднє оброблення HTTP-логів, LLM-агента (Gemini) з Function Calling, векторну пам'ять інцидентів (ChromaDB) та контрольовані функції реагування. Репозиторій також містить повний експериментальний стенд для порівняльного аналізу з промисловою SIEM-системою Wazuh.

---

## 📋 Зміст

- [Архітектура](#-архітектура)
- [Структура репозиторію](#-структура-репозиторію)
- [Технологічний стек](#-технологічний-стек)
- [Встановлення та налаштування](#-встановлення-та-налаштування)
- [Набір даних](#-набір-даних)
- [Запуск експериментів](#-запуск-експериментів)
- [Оцінка результатів](#-оцінка-результатів)
- [Ліцензія](#-ліцензія)

---

## 🏗 Архітектура

Запропонована IDS реалізує **чотирирівневу архітектуру**, де кожен рівень виконує окрему функцію в конвеєрі аналізу загроз:

```
┌───────────────────────────────────────────────────────────────────────┐
│                     HTTP Access Logs (вхідний потік)                 │
└───────────────────────────────┬───────────────────────────────────────┘
                                ▼
┌───────────────────────────────────────────────────────────────────────┐
│  РІВЕНЬ 1 — Детерміноване попереднє оброблення (Preprocessing)       │
│  ┌──────────────┐ ┌─────────────────┐ ┌────────────────────────────┐ │
│  │  Whitelist    │ │  HTTP-aware     │ │  IP Behavioral Enrichment  │ │
│  │  Filtering    │ │  Compression    │ │  (8 поведінкових           │ │
│  │  (RFC 1918,   │ │  (URL-decode,   │ │   детекторів: brute-force, │ │
│  │   відомі      │ │   нормалізація, │ │   IDOR, rapid-fire, C2     │ │
│  │   боти)       │ │   кластерування)│ │   beacon та ін.)           │ │
│  └──────────────┘ └─────────────────┘ └────────────────────────────┘ │
│                                                                       │
│  PII Sanitizer: детерміноване хешування email, паролів, IBAN          │
│  перед передачею в хмару (GDPR compliance)                            │
└───────────────────────────────┬───────────────────────────────────────┘
                                ▼
┌───────────────────────────────────────────────────────────────────────┐
│  РІВЕНЬ 2 — LLM-агент «Watchman» (Gemini + Function Calling)        │
│                                                                       │
│  • Аналіз стиснутих батчів з урахуванням контексту та наміру          │
│  • Manual Function Calling (ітеративний цикл до 5 tool calls)        │
│  • Persistent Session, Clean Context (KV cache без накопичення)       │
│  • Кешування LLM-відповідей (keyed by config fingerprint)            │
└──────────────┬──────────────────────────────────┬─────────────────────┘
               │ query_historian()                │ block_entity()
               │ search_similar_anomalies()       │ record_incident()
               ▼                                  ▼
┌───────────────────────────────────────────────────────────────────────┐
│  РІВЕНЬ 3 — Контрольовані функції реагування (Tools)                 │
│                                                                       │
│  • query_historian(entity_id) — запит історії сутності                │
│  • search_similar_anomalies(description) — семантичний пошук          │
│  • record_incident(entity_id, description) — збереження інциденту     │
│  • block_entity(entity_id, reason, duration_sec) — блокування         │
│                                                                       │
│  Валідація: перевірка entity_id на валідну IP, розділення              │
│  operational findings (APP_BUG) від security incidents                │
└───────────────────────────────┬───────────────────────────────────────┘
                                ▼
┌───────────────────────────────────────────────────────────────────────┐
│  РІВЕНЬ 4 — Довгострокова пам'ять «Historian» (ChromaDB + SQLite)    │
│                                                                       │
│  • ChromaDB (cosine similarity) — семантичний пошук інцидентів        │
│  • SQLite — надшвидке зберігання сирих логів по entity_id             │
│  • Рекурсивна сумаризація (Recursive Summarization):                  │
│    watchman_notes → historian_summary (стиснення через LLM)           │
│  • Квотування: ≤18 сирих логів + 1 summary на сутність               │
└───────────────────────────────────────────────────────────────────────┘
```

### Інфраструктурний шар

| Компонент | Опис |
|-----------|------|
| **KeyRotator** | Round-robin ротація API-ключів Gemini з автоматичним відновленням вичерпаних ключів о 10:00 (Kyiv TZ) |
| **ResilientClient** | Обгортка над `genai.Client` з диференціацією per-key vs. model-level rate limits, exponential backoff, circuit breaker |
| **AdvancedSanitizer** | Детерміноване хешування PII (SHA-256 pseudonymization) з Local Vault для зворотного мапінгу |

---

## 📁 Структура репозиторію

```
IDS_Framework/
│
├── ids/                           # Ядро IDS
│   ├── config/                    # Центральна конфігурація + .env.example
│   │   ├── __init__.py            # Налаштування моделі, промпти, шляхи
│   │   └── .env.example           # Шаблон для API-ключів
│   ├── preprocessing/             # Рівень 1: детерміноване оброблення
│   │   ├── log_processor.py       # HTTP-aware compression, behavioral enrichment
│   │   └── sanitizer.py           # PII Masking (GDPR compliance)
│   ├── agent/                     # Рівень 2 + 3: LLM-агент та інструменти
│   │   ├── watchman.py            # WatchmanAgent — Gemini з Function Calling
│   │   └── tools.py               # 4 контрольовані функції + Recursive Summarization
│   ├── memory/                    # Рівень 4: довгострокова пам'ять
│   │   └── historian.py           # HistorianDB — ChromaDB + SQLite
│   ├── infrastructure/            # Інфраструктурний шар
│   │   ├── key_rotator.py         # KeyRotator + ResilientClient
│   │   └── logger.py              # Налаштування логування
│   └── runtime.py                 # Orchestration: replay → preprocessing → agent → metrics
│
├── comparison/                    # Експериментальний стенд
│   ├── cli.py                     # Єдиний CLI для всіх команд
│   ├── dataset_generator.py       # Генератор тестового набору з інжекцією атак
│   ├── replay.py                  # Replay stream + Suppression Policy
│   ├── metrics.py                 # Entity/Event/Response-level метрики
│   ├── aggregate.py               # Агрегація порівняльних таблиць
│   ├── deep_analysis.py           # Глибокий порівняльний аналіз
│   └── manifest.py                # Dataset manifest management
│
├── wazuh/                         # Wazuh baseline
│   └── runtime.py                 # Docker-based Wazuh replay + measurement harness
│
├── scripts/                       # Допоміжні утиліти
│   └── print_batch_prompt.py      # Візуалізація стиснутих батчів
│
├── tests/                         # Unit-тести
│   ├── test_metrics.py            # Тести метрик
│   ├── test_replay_suppression.py # Тести suppression policy
│   ├── test_wazuh_runtime.py      # Тести Wazuh runtime
│   ├── test_wazuh_alert_blocks.py # Тести парсингу Wazuh alerts
│   └── test_cli_suppression_defaults.py
│
├── data/                          # Dataset (не комітиться, див. нижче)
│   └── README.md                  # Інструкція завантаження
├── requirements.txt               # Python залежності
├── .gitignore                     # Runtime артефакти виключені з Git
└── README.md                      # Цей файл
```

**Не зберігаються в Git:** `data/access.log`, згенеровані `data/*.json`, `results/`, `logs/`, `historian_vector_db/`, `__pycache__/`, `ids/config/.env`.

---

## 🔧 Технологічний стек

| Категорія | Технологія | Призначення |
|-----------|-----------|-------------|
| LLM | **Google Gemini 3.1 Flash Lite** | Аналіз загроз, Function Calling |
| Пам'ять | **Gemma 4 31B IT** | Рекурсивна сумаризація інцидентів |
| Vector DB | **ChromaDB** (cosine similarity) | Семантичний пошук схожих інцидентів |
| RDBMS | **SQLite** | Надшвидке зберігання сирих логів |
| Log Compression | **Drain3** | Базовий алгоритм кластерування логів |
| PII | **SHA-256 Pseudonymization** | GDPR-compliant маскування |
| Baseline | **Wazuh 4.7.3** (Docker) | Промислова SIEM для порівняння |
| Мова | **Python 3.12+** | Імплементація всіх модулів |

---

## 🚀 Встановлення та налаштування

### Передумови

- Python 3.12+
- Docker (для Wazuh baseline)
- API-ключ(і) Google Gemini

### Крок 1. Клонування репозиторію

```bash
git clone https://github.com/Mayored/IDS_LLM.git
cd IDS_LLM
```

### Крок 2. Створення віртуального середовища

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1      # Windows (PowerShell)
# source .venv/bin/activate       # Linux / macOS
pip install -r requirements.txt
```

### Крок 3. Конфігурація API-ключів

```powershell
Copy-Item ids/config/.env.example ids/config/.env
```

Відредагуйте `ids/config/.env` та додайте ваші Gemini API ключі:

```env
# Рекомендований формат: по одному ключу на змінну.
# Система ротує ключі у числовому порядку (round-robin).
GOOGLE_API_KEY1=your_key_here
GOOGLE_API_KEY2=another_key_here
```

> ⚠️ Файл `ids/config/.env` ігнорується через `.gitignore` і **ніколи** не повинен потрапляти в Git.

### Крок 4. Швидка перевірка (без dataset)

```powershell
python -m compileall ids comparison wazuh scripts tests
python -m unittest discover tests
```

---

## 📊 Набір даних

### Джерело

У роботі використано публічний Kaggle dataset — [Web Server Access Logs](https://www.kaggle.com/datasets/eliasdabbas/web-server-access-logs) (ліцензія: **CC0 Public Domain**).

Dataset містить реальні Nginx access logs e-commerce сайту `zanbil.ir` (~**3.5 ГБ** у форматі Apache Combined Log).

### Чому dataset не в репозиторії

Розмір `access.log` (~3.5 ГБ) перевищує ліміти GitHub (100 MiB для звичайних файлів, 2 ГБ для Git LFS Free). Тому dataset завантажується окремо.

### Завантаження

**Варіант A** — через Kaggle CLI:

```bash
pip install kaggle
kaggle datasets download -d eliasdabbas/web-server-access-logs -p data --unzip
```

**Варіант B** — вручну зі [сторінки Kaggle](https://www.kaggle.com/datasets/eliasdabbas/web-server-access-logs), покладіть `access.log` у директорію `data/`.

### Генерація тестового набору

Команда `generate-dataset` створює тестовий журнал з інжектованими атаками різних категорій (SQLi, XSS, LFI, RCE, Brute Force, IDOR, SSRF тощо), ground truth та dataset manifest:

```powershell
python -m comparison.cli generate-dataset --seed 42
```

Результат:

```
data/access_test.log         # Тестовий журнал з атаками
data/ground_truth.json       # Розмітка: IP → категорія атаки
data/dataset_manifest.json   # Маніфест з метаданими dataset-у
```

---

## ▶️ Запуск експериментів

### Повна послідовність відтворення результатів

```powershell
# 1. Генерація тестового набору
python -m comparison.cli generate-dataset --seed 42

# 2. Запуск власної IDS (Benchmark: фіксоване вікно по 500 рядків)
python -m comparison.cli run-ids --mode benchmark

# 3. Запуск власної IDS (Simulation: часове вікно по 60 секунд)
python -m comparison.cli run-ids --mode simulation

# 4. Запуск Wazuh baseline (потрібен Docker)
python -m comparison.cli run-wazuh --mode benchmark
python -m comparison.cli run-wazuh --mode simulation

# 5. Агрегація порівняльних таблиць
python -m comparison.cli aggregate

# 6. Глибокий порівняльний аналіз
python -m comparison.cli deep-analysis
```

### Режими роботи

| Режим | Вікно | Опис |
|-------|-------|------|
| `benchmark` | 500 рядків (count) | Фіксована кількість подій на вікно, offline аналіз |
| `simulation` | 60 секунд (time) | Часове вікно, імітація онлайн потоку |

> ⚠️ Команди `run-ids` використовують LLM API — перевірте активність ключів та можливі витрати перед запуском.

---

## 📈 Оцінка результатів

Кожен запуск (`run-ids`, `run-wazuh`) генерує JSON-звіт у `results/` з багаторівневою системою метрик:

| Рівень метрик | Опис |
|---------------|------|
| `entity_level` | IP-level: TP, FP, FN, TN, Precision, Recall, F1-Score |
| `event_level` | Malicious/benign log-event метрики |
| `response_level` | Block/monitor якість, TTD (Time-To-Detect), TTB (Time-To-Block), suppression |
| `quality_flags` | Наукова валідність запуску (`scientific_validity`) |
| `run_metadata` | Модель, thinking level, config fingerprint |
| `api_instrumentation` | Статистика API: retries, rate limits, cache hits |
| `operational_findings` | Не-intrusion знахідки: APP_BUG, SEO issues |

### Наукова валідність

Для фінальних таблиць дисертації використовуються **тільки** запуски з:

```json
{
  "quality_flags": {
    "scientific_validity": "clean",
    "non_ip_action_entity_count": 0,
    "timestamp_mismatch": false
  }
}
```

Запуски з `"scientific_validity": "diagnostic"` придатні для debugging та аналізу тенденцій, але не як фінальні результати.

---

## 📜 Ліцензія

Цей репозиторій є додатком до магістерської дисертації та призначений для академічного використання.

Dataset [Web Server Access Logs](https://www.kaggle.com/datasets/eliasdabbas/web-server-access-logs) використовується під ліцензією **CC0 Public Domain**.
