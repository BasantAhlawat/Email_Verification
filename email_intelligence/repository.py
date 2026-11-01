import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

from .models import Observation, VerificationResult


class VerificationRepository:
    def __init__(self, path: Path) -> None:
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as connection:
            connection.executescript("""
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS results (
                    id TEXT PRIMARY KEY, email TEXT NOT NULL, status TEXT NOT NULL,
                    created_at TEXT NOT NULL, payload TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS jobs (
                    id TEXT PRIMARY KEY, name TEXT NOT NULL, created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS job_items (
                    id INTEGER PRIMARY KEY, job_id TEXT NOT NULL REFERENCES jobs(id), email TEXT NOT NULL,
                    state TEXT NOT NULL DEFAULT 'queued', attempts INTEGER NOT NULL DEFAULT 0,
                    result_id TEXT REFERENCES results(id), error TEXT
                );
                CREATE INDEX IF NOT EXISTS pending_items ON job_items(state, id);
                CREATE INDEX IF NOT EXISTS items_by_job ON job_items(job_id);
                CREATE INDEX IF NOT EXISTS recent_results ON results(created_at DESC);
                CREATE TABLE IF NOT EXISTS delivery_tests (
                    id TEXT PRIMARY KEY, result_id TEXT NOT NULL REFERENCES results(id),
                    recipient TEXT NOT NULL, message_id TEXT NOT NULL UNIQUE, created_at TEXT NOT NULL,
                    payload TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS monitor_state (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            """)

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self.path, timeout=15)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys=ON")
        try:
            with connection:
                yield connection
        finally:
            connection.close()

    def _save(self, connection: sqlite3.Connection, result: VerificationResult) -> None:
        connection.execute("INSERT INTO results VALUES (?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET "
                   "email=excluded.email, status=excluded.status, created_at=excluded.created_at, payload=excluded.payload",
                           (result.id, result.email, result.status, result.created_at.isoformat(), result.model_dump_json()))

    def save(self, result: VerificationResult) -> None:
        with self.connect() as connection:
            self._save(connection, result)

    def get(self, result_id: str) -> VerificationResult | None:
        with self.connect() as connection:
            row = connection.execute("SELECT payload FROM results WHERE id=?", (result_id,)).fetchone()
        return VerificationResult.model_validate_json(row["payload"]) if row else None

    def results(self, limit: int = 100, offset: int = 0, status: str | None = None,
                job_id: str | None = None) -> list[VerificationResult]:
        sql = "SELECT results.payload FROM results WHERE 1=1"
        params: list[Any] = []
        if status:
            sql += " AND results.status=?"
            params.append(status)
        if job_id:
            sql += " AND results.id IN (SELECT result_id FROM job_items WHERE job_id=?)"
            params.append(job_id)
        sql += " ORDER BY results.created_at DESC LIMIT ? OFFSET ?"
        with self.connect() as connection:
            rows = connection.execute(sql, (*params, limit, offset)).fetchall()
        return [VerificationResult.model_validate_json(row["payload"]) for row in rows]

    def summary(self) -> dict[str, int]:
        with self.connect() as connection:
            return {row["status"]: row["total"] for row in connection.execute(
                "SELECT status, COUNT(*) AS total FROM results GROUP BY status")}

    def create_job(self, emails: list[str], name: str) -> str:
        job_id = str(uuid4())
        with self.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            pending = connection.execute("SELECT COUNT(*) FROM job_items WHERE state IN ('queued', 'running')").fetchone()[0]
            if pending + len(emails) > 10000:
                raise ValueError("Queue capacity reached; wait for existing jobs to complete")
            connection.execute("INSERT INTO jobs VALUES (?, ?, ?)", (job_id, name[:200], datetime.now(UTC).isoformat()))
            connection.executemany("INSERT INTO job_items(job_id, email) VALUES (?, ?)",
                                   [(job_id, email) for email in emails])
        return job_id

    def recover(self) -> None:
        with self.connect() as connection:
            connection.execute("UPDATE job_items SET state=CASE WHEN attempts<3 THEN 'queued' ELSE 'failed' END, "
                               "error='Worker interrupted before completion' WHERE state='running'")

    def claim(self) -> dict[str, Any] | None:
        with self.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute("SELECT * FROM job_items WHERE state='queued' ORDER BY id LIMIT 1").fetchone()
            if not row:
                return None
            connection.execute("UPDATE job_items SET state='running', attempts=attempts+1 WHERE id=?", (row["id"],))
            return dict(row)

    def complete(self, item_id: int, result: VerificationResult) -> None:
        with self.connect() as connection:
            self._save(connection, result)
            connection.execute("UPDATE job_items SET state='done', result_id=?, error=NULL WHERE id=?", (result.id, item_id))

    def fail(self, item_id: int, error: str) -> None:
        with self.connect() as connection:
            connection.execute("UPDATE job_items SET state='failed', error=? WHERE id=?", (error[:2000], item_id))

    def jobs(self, job_id: str | None = None) -> list[dict[str, Any]]:
        with self.connect() as connection:
            rows = connection.execute("""
                SELECT jobs.*, COUNT(items.id) AS total,
                    SUM(items.state='done') AS completed, SUM(items.state='running') AS running,
                    SUM(items.state='queued') AS queued, SUM(items.state='failed') AS failed
                FROM jobs JOIN job_items AS items ON jobs.id=items.job_id
                WHERE (? IS NULL OR jobs.id=?) GROUP BY jobs.id ORDER BY jobs.created_at DESC LIMIT 100
            """, (job_id, job_id)).fetchall()
        return [dict(row) for row in rows]

    def retry_emails(self, job_id: str) -> list[str]:
        with self.connect() as connection:
            rows = connection.execute("""
                SELECT items.email, items.state, results.payload FROM job_items AS items
                LEFT JOIN results ON items.result_id=results.id WHERE items.job_id=?
                AND items.state IN ('done', 'failed')
            """, (job_id,)).fetchall()
        return [row["email"] for row in rows if row["state"] == "failed" or
                (row["payload"] and json.loads(row["payload"])["temporary_error"])]

    def job_errors(self, job_id: str) -> list[dict[str, Any]]:
        with self.connect() as connection:
            return [dict(row) for row in connection.execute(
                "SELECT id, email, attempts, error FROM job_items WHERE job_id=? AND state='failed' LIMIT 1000", (job_id,))]

    def job_items(self, job_id: str) -> list[dict[str, Any]]:
        with self.connect() as connection:
            rows = connection.execute("""
                SELECT items.id, items.email, items.state, items.attempts, items.error, items.result_id,
                       results.payload FROM job_items AS items
                LEFT JOIN results ON items.result_id=results.id WHERE items.job_id=? ORDER BY items.id
            """, (job_id,)).fetchall()
        items = []
        for number, row in enumerate(rows, start=1):
            item = dict(row)
            payload = item.pop("payload")
            result = json.loads(payload) if payload else None
            item["row_number"] = number
            item["result"] = ({key: value for key, value in result.items() if key != "observations"}
                              if result else None)
            items.append(item)
        return items

    def save_delivery(self, test: dict[str, Any]) -> None:
        with self.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute("INSERT INTO delivery_tests VALUES (?, ?, ?, ?, ?, ?) "
                               "ON CONFLICT(id) DO UPDATE SET payload=excluded.payload",
                               (test["id"], test["result_id"], test["recipient"], test["message_id"],
                                test["created_at"], json.dumps(test)))
            row = connection.execute("SELECT payload FROM results WHERE id=?", (test["result_id"],)).fetchone()
            result = VerificationResult.model_validate_json(row["payload"])
            result.delivery_test_attempted = True
            if test.get("delivery_accepted") is True:
                result.delivery_accepted = True
            result.bounce_received |= any(event.get("action") == "failed" for event in test.get("events", []))
            result.observations.append(Observation(stage="delivery", outcome=test["state"], details={
                "test_id": test["id"], "message_id": test["message_id"], "acceptance": test.get("delivery_accepted"),
                "events": test.get("events", []), "error": test.get("error")}))
            self._save(connection, result)

    def get_delivery(self, test_id: str) -> dict[str, Any] | None:
        with self.connect() as connection:
            row = connection.execute("SELECT payload FROM delivery_tests WHERE id=?", (test_id,)).fetchone()
        return json.loads(row["payload"]) if row else None

    def deliveries(self, result_id: str) -> list[dict[str, Any]]:
        with self.connect() as connection:
            return [json.loads(row["payload"]) for row in connection.execute(
                "SELECT payload FROM delivery_tests WHERE result_id=? ORDER BY created_at DESC", (result_id,))]

    def find_delivery(self, identifier: str) -> dict[str, Any] | None:
        with self.connect() as connection:
            row = connection.execute("SELECT payload FROM delivery_tests WHERE id=? OR message_id=?",
                                     (identifier, identifier)).fetchone()
        return json.loads(row["payload"]) if row else None

    def monitor_cursor(self, key: str) -> int:
        with self.connect() as connection:
            row = connection.execute("SELECT value FROM monitor_state WHERE key=?", (key,)).fetchone()
        return int(row["value"]) if row else 0

    def save_cursor(self, key: str, value: int) -> None:
        with self.connect() as connection:
            connection.execute("INSERT INTO monitor_state VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                               (key, str(value)))