# IDS Framework

Програмний комплекс до магістерської дисертації, присвяченої дослідженню IDS на базі чотирирівневої архітектури з LLM-агентом, пам'яттю інцидентів і контрольованими функціями реагування. Репозиторій також містить експериментальний шар для порівняння власної IDS з baseline на базі Wazuh.

Проєкт призначений для відтворення експериментів дипломної роботи: генерації тестового набору з HTTP access log, запуску IDS, запуску Wazuh у Docker та побудови порівняльних метрик.

## Що Входить У Репозиторій

```text
IDS_Framework/
├── ids/                  # Власна IDS: preprocessing, LLM agent, tools, memory, runtime
├── wazuh/                # Wazuh baseline runtime
├── comparison/           # CLI, dataset generator, replay, metrics, reports
├── scripts/              # Допоміжні інструменти
├── tests/                # Unit tests
├── data/README.md        # Інструкція для dataset; сам dataset не комітиться
├── requirements.txt      # Python dependencies
└── README.md
```

Runtime-артефакти не зберігаються в Git: `data/access.log`, згенеровані `data/*.json`, `results/`, `logs/`, `historian_vector_db/`, `__pycache__/` та локальний `ids/config/.env`.

## Чому Dataset Не В Репозиторії

У роботі використано публічний Kaggle dataset [Web Server Access Logs](https://www.kaggle.com/datasets/eliasdabbas/web-server-access-logs). Dataset містить `access.log` з Nginx access logs ecommerce-сайту `zanbil.ir` та додатковий файл `client_hostname.csv`. Ліцензія dataset на Kaggle: CC0 Public Domain.

Сирий файл `data/access.log` має приблизно 3.5 GB. GitHub блокує звичайні Git-файли понад 100 MiB, а Git LFS на GitHub Free має per-file ліміт 2 GB. Тому повний dataset не зберігається в репозиторії, а завантажується окремо з Kaggle.

Варіант через Kaggle CLI:

```powershell
pip install kaggle
kaggle datasets download -d eliasdabbas/web-server-access-logs -p data --unzip
```

Або завантажте dataset вручну зі сторінки Kaggle і покладіть основний файл сюди:

```text
data/access.log
```

Потім згенеруйте тестовий набір:

```powershell
python -m comparison.cli generate-dataset --seed 42
```

Це створить:

```text
data/access_test.log
data/ground_truth.json
data/dataset_manifest.json
```

## Секрети Та API Ключі

IDS використовує Gemini API. Реальні ключі не повинні потрапляти в Git.

1. Скопіюйте приклад конфігурації:

```powershell
Copy-Item ids/config/.env.example ids/config/.env
```

2. Заповніть власні ключі:

```text
GOOGLE_API_KEY1=your_key_here
GOOGLE_API_KEY2=another_key_here
```

Також підтримується старий формат:

```text
GOOGLE_API_KEYS=key1,key2,key3
```

Файл `ids/config/.env` ігнорується через `.gitignore`.

## Підготовка Середовища

```powershell
cd IDS_Framework
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

Для Wazuh baseline потрібен Docker. Runtime використовує офіційний образ:

```text
wazuh/wazuh-manager:4.7.3
```

Wazuh запускається без custom detection rules або decoders. Додається лише measurement harness для подачі Apache log, читання alerts і фіксації active-response подій.

## Швидка Перевірка

Без повного dataset можна перевірити синтаксис і unit tests:

```powershell
python -m compileall ids comparison wazuh scripts tests
python -m unittest discover tests
```

Повний експеримент потребує `data/access.log` і Gemini API keys.

## Команди Експерименту

Згенерувати dataset з `data/access.log`:

```powershell
python -m comparison.cli generate-dataset --seed 42
```

Запустити власну IDS:

```powershell
python -m comparison.cli run-ids --mode benchmark
python -m comparison.cli run-ids --mode simulation
```

Запустити Wazuh:

```powershell
python -m comparison.cli run-wazuh --mode benchmark
python -m comparison.cli run-wazuh --mode simulation
```

Зібрати порівняльні таблиці:

```powershell
python -m comparison.cli aggregate
python -m comparison.cli deep-analysis
```

Wazuh smoke-перевірка на меншому вікні:

```powershell
python -m comparison.cli run-wazuh --mode benchmark --window-value 10000 --output results/wazuh_smoke_report.json
```

## Дані Та Результати

`data/access.log` є єдиним raw input файлом. Команда `generate-dataset` створює тестовий журнал з інжектованими атаками, ground truth і manifest.

Команди запуску створюють `results/*.json`. Папки `results/`, `logs/`, `historian_vector_db/` та згенеровані файли в `data/` можна видалити перед новим експериментом.

Кожен report містить кілька шарів метрик:

```text
metrics / entity_level   # IP-level TP/FP/FN/TN
event_level              # malicious/benign log-event metrics
response_level           # block/monitor quality, TTD/TTB, suppression
quality_flags            # scientific validity and diagnostic flags
run_metadata             # model, thinking level, config fingerprint
timing_breakdown         # replay and Wazuh timing
suppression_*            # logical-time firewall filter metadata
```

Для фінальних наукових таблиць використовуйте лише запуски з:

```text
quality_flags.scientific_validity = "clean"
quality_flags.non_ip_action_entity_count = 0
quality_flags.timestamp_mismatch = false
```

Якщо `quality_flags.scientific_validity = "diagnostic"`, запуск придатний для debugging і аналізу тенденцій, але не як фінальна таблиця дисертації.

## Архітектура

Власна IDS має чотири рівні:

1. `ids/preprocessing/` - deterministic parsing, URL-decoding, normalization, clustering, behavioral detectors, PII masking.
2. `ids/agent/` - WatchmanAgent на базі Gemini з function calling і кешуванням відповідей.
3. `ids/agent/tools.py` - контрольовані функції `query_historian`, `search_similar_anomalies`, `record_incident`, `block_entity`.
4. `ids/memory/` - HistorianDB на базі ChromaDB і SQLite для пам'яті інцидентів.

Шар `comparison/` не залежить від внутрішньої реалізації IDS або Wazuh і забезпечує однаковий replay, suppression policy та метрики для обох систем.

## Рекомендований Порядок Відтворення

```powershell
python -m comparison.cli generate-dataset --seed 42
python -m comparison.cli run-ids --mode benchmark
python -m comparison.cli run-ids --mode simulation
python -m comparison.cli run-wazuh --mode benchmark
python -m comparison.cli run-wazuh --mode simulation
python -m comparison.cli aggregate
python -m comparison.cli deep-analysis
```

IDS benchmark і simulation використовують LLM API, тому перед запуском перевірте активність ключів і можливі витрати.
