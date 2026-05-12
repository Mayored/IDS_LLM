"""
The Historian — Модуль Стану (State Management Module).

Векторна база даних на основі ChromaDB для зберігання, пошуку
та рекурсивної сумаризації подій безпеки.
"""

import time
import uuid
import logging
import sqlite3
import os
import chromadb
from ids import config

logger = logging.getLogger("ids_framework.historian")


class HistorianDB:
    """
    Векторна база даних для зберігання історії подій безпеки.

    Використовує ChromaDB з cosine similarity для семантичного
    пошуку схожих інцидентів та побудови профілю сутностей.
    """

    def __init__(self, db_dir: str = config.CHROMA_DB_DIR):
        os.makedirs(db_dir, exist_ok=True)
        self.client = chromadb.PersistentClient(path=db_dir)
        self.collection = self.client.get_or_create_collection(
            name=config.COLLECTION_NAME, metadata={"hnsw:space": "cosine"}
        )
        
        # База даних високої швидкодії для зберігання сирих логів
        self.sqlite_conn = sqlite3.connect(os.path.join(db_dir, "raw_logs.db"), check_same_thread=False)
        self.sqlite_conn.execute("CREATE TABLE IF NOT EXISTS raw_logs (id TEXT PRIMARY KEY, entity_id TEXT, timestamp TEXT, log TEXT)")
        self.sqlite_conn.execute("CREATE INDEX IF NOT EXISTS idx_entity ON raw_logs(entity_id)")
        self.sqlite_conn.commit()
        
        logger.info(f"Historian DB ініціалізовано (ChromaDB + SQLite)")

    def add_event(self, entity_id: str, description: str, event_type: str = "watchman_note") -> None:
        """Додає нову подію для сутності у векторну базу."""
        timestamp = time.strftime("%Y-%m-%d %H:%M:%S")
        doc_id = f"{entity_id}_{uuid.uuid4()}"

        self.collection.add(
            documents=[description],
            metadatas=[{"entity_id": entity_id, "timestamp": timestamp, "event_type": event_type}],
            ids=[doc_id],
        )
        logger.debug(f"DB add_event: {entity_id} @ {timestamp} ({event_type})")

    def add_raw_logs(self, entity_id: str, logs: list[str]) -> None:
        """Пакетно додає сирі рядки логів для вказаної IP-адреси у надшвидку SQLite."""
        if not logs:
            return
            
        timestamp = time.strftime("%Y-%m-%d %H:%M:%S")
        data = [(f"{entity_id}_raw_{uuid.uuid4()}", entity_id, timestamp, log) for log in logs]
        
        self.sqlite_conn.executemany("INSERT INTO raw_logs VALUES (?, ?, ?, ?)", data)
        self.sqlite_conn.commit()

    def add_raw_logs_batch(self, ip_lines: dict[str, list[str]]) -> None:
        """Пакетно додає сирі рядки логів для багатьох IP-адрес одночасно, мінімізуючи виклики БД."""
        if not ip_lines:
            return
            
        timestamp = time.strftime("%Y-%m-%d %H:%M:%S")
        data = []
        for entity_id, logs in ip_lines.items():
            for log in logs:
                data.append((f"{entity_id}_raw_{uuid.uuid4()}", entity_id, timestamp, log))
            
        if data:
            self.sqlite_conn.executemany("INSERT INTO raw_logs VALUES (?, ?, ?, ?)", data)
            self.sqlite_conn.commit()

    def enforce_quota(self, entity_id: str) -> None:
        """
        Забезпечує ліміт у ~18 записів для сирих логів у SQLite.
        Очищає ChromaDB від старих нотаток/зведень.
        """
        # Для SQLite (raw_logs) утримуємо ліміт ≈ 18
        self.sqlite_conn.execute(
            "DELETE FROM raw_logs WHERE id IN (SELECT id FROM raw_logs WHERE entity_id = ? ORDER BY timestamp DESC LIMIT -1 OFFSET 18)", 
            (entity_id,)
        )
        self.sqlite_conn.commit()
        
        # Для ChromaDB
        results = self.collection.get(where={"entity_id": entity_id})
        if not results or not results.get("documents"):
            return
            
        paired = list(zip(results["ids"], results["metadatas"]))
        paired.sort(key=lambda x: x[1].get("timestamp", ""))
        
        h_summaries = [x for x in paired if x[1].get("event_type") == "historian_summary"]
        w_notes = [x for x in paired if x[1].get("event_type") == "watchman_note"]
        
        ids_to_delete = []
        if len(h_summaries) > 1:
            ids_to_delete.extend([x[0] for x in h_summaries[:-1]])
            
        if len(w_notes) > 1:
            ids_to_delete.extend([x[0] for x in w_notes[:-1]])
            
        if ids_to_delete:
            self.collection.delete(ids=ids_to_delete)

    def enforce_quota_batch(self, entity_ids: list[str]) -> None:
        """Пакетно забезпечує ліміт у 18 записів сирих логів для списку сутностей."""
        if not entity_ids:
            return

        for ent_id in entity_ids:
            self.sqlite_conn.execute(
                "DELETE FROM raw_logs WHERE id IN (SELECT id FROM raw_logs WHERE entity_id = ? ORDER BY timestamp DESC LIMIT -1 OFFSET 18)", 
                (ent_id,)
            )
        self.sqlite_conn.commit()

    def get_raw_events(self, entity_id: str) -> dict:
        """Повертає всі події сутності з їх ID для подальшої обробки (стиснення)."""
        return self.collection.get(where={"entity_id": entity_id})

    def delete_events(self, ids: list) -> None:
        """Видаляє події за їх ID (використовується після стиснення)."""
        if ids:
            self.collection.delete(ids=ids)

    def get_history(self, entity_id: str, limit: int = 20) -> str:
        """
        Повертає текстову історію активності сутності.

        Гарантії:
        - Якщо для сутності існує historian_summary, воно ЗАВЖДИ
          включається першим і ніколи не витісняється лімітом.
        - Залишок ліміту (limit - кількість_summary - кількість_watchman_notes)
          заповнюється найновішими сирими логами.
        """
        # 1. Забираємо аналітичні дані з ChromaDB (summary + watchman notes)
        summaries = []
        watchman_notes = []
        
        chroma_res = self.collection.get(where={"entity_id": entity_id})
        if chroma_res and chroma_res.get("documents"):
            for doc, meta in zip(chroma_res["documents"], chroma_res["metadatas"]):
                ts = meta.get("timestamp", "")
                ev_type = meta.get("event_type", "unknown")
                if ev_type == "historian_summary":
                    summaries.append((ts, doc, meta))
                elif ev_type == "watchman_note":
                    watchman_notes.append((ts, doc, meta))

        # 2. Рахуємо, скільки слотів залишається для сирих логів
        #    Summary та watchman notes зарезервовані і ніколи не витісняються
        reserved_slots = len(summaries) + len(watchman_notes)
        raw_log_limit = max(limit - reserved_slots, 1)  # Мінімум 1 сирий лог

        # 3. Забираємо сирі логи з SQLite (тільки залишок ліміту)
        raw_logs = []
        cursor = self.sqlite_conn.execute(
            "SELECT timestamp, log FROM raw_logs WHERE entity_id = ? ORDER BY timestamp DESC LIMIT ?", 
            (entity_id, raw_log_limit)
        )
        for row in cursor.fetchall():
            raw_logs.append((row[0], row[1], {"event_type": "raw_log", "timestamp": row[0]}))

        if not summaries and not watchman_notes and not raw_logs:
            return f"Немає попередніх записів для сутності: {entity_id}."

        # 4. Збираємо фінальний результат: summary завжди зверху
        history = []
        
        # Summary — завжди першими (відсортовані хронологічно)
        summaries.sort(key=lambda x: x[0])
        for ts, doc, meta in summaries:
            history.append(f"[{ts}] [HISTORIAN SUMMARY (створено: {ts})]: {doc}")

        # Watchman notes — хронологічно
        watchman_notes.sort(key=lambda x: x[0])
        for ts, doc, meta in watchman_notes:
            history.append(f"[{ts}] [WATCHMAN NOTE]: {doc}")

        # Raw logs — хронологічно (від старіших до новіших)
        raw_logs.sort(key=lambda x: x[0])
        for ts, doc, meta in raw_logs:
            history.append(f"[{ts}] [RAW LOG]: {doc}")

        return "\n".join(history)

    def search_similar(self, query: str, n_results: int = 5) -> str:
        """
        Семантичний пошук схожих подій у векторній базі.
        Шукає ТІЛЬКИ серед аналітичних висновків (watchman_note, historian_summary),
        ігноруючи технічні сирі логи (raw_log).
        """
        results = self.collection.query(
            query_texts=[query],
            n_results=n_results,
            where={"event_type": {"$in": ["watchman_note", "historian_summary"]}}
        )

        if not results.get("documents") or not results["documents"][0]:
            return "Схожих інцидентів у базі не знайдено."

        similar = []
        for i in range(len(results["documents"][0])):
            doc = results["documents"][0][i]
            meta = results["metadatas"][0][i]
            dist = results["distances"][0][i]
            ev_type = meta.get("event_type", "unknown")
            similar.append(
                f"[{meta['timestamp']}] {meta['entity_id']} ({ev_type}): {doc} "
                f"(Схожість: {1 - dist:.2f})"
            )

        return "\n".join(similar)


