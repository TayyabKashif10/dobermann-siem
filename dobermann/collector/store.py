"""The event store: one SQLite table, kept outside the company's own folder.

Events can be added and, once past retention, purged. They cannot be changed.
"""
from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path

COLUMNS = ("timestamp", "collected_at", "host", "source", "event_type", "outcome", "user",
           "src_ip", "src_port", "src_host", "src_zone", "dest_ip", "dest_host", "dest_port", "dest_service",
           "assigned_ip", "reason", "is_primary", "details", "log_path", "file_id", "raw")

SCHEMA = f"""
CREATE TABLE IF NOT EXISTS events(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL, collected_at TEXT NOT NULL, host TEXT NOT NULL, source TEXT NOT NULL, event_type TEXT NOT NULL,
    outcome TEXT, user TEXT, src_ip TEXT, src_port INTEGER, src_host TEXT, src_zone TEXT,
    dest_ip TEXT, dest_host TEXT, dest_port INTEGER, dest_service TEXT, assigned_ip TEXT, reason TEXT,
    is_primary INTEGER NOT NULL DEFAULT 1, details TEXT NOT NULL DEFAULT '{{}}', log_path TEXT, file_id TEXT, raw TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS events_time ON events(timestamp);
CREATE INDEX IF NOT EXISTS events_type ON events(event_type, timestamp);
CREATE INDEX IF NOT EXISTS events_src ON events(src_ip, timestamp);
CREATE INDEX IF NOT EXISTS events_user ON events(user, timestamp);
CREATE INDEX IF NOT EXISTS events_host ON events(host, timestamp);
CREATE INDEX IF NOT EXISTS events_assigned ON events(assigned_ip, timestamp) WHERE assigned_ip IS NOT NULL;
CREATE TRIGGER IF NOT EXISTS events_fixed BEFORE UPDATE ON events BEGIN SELECT RAISE(ABORT, 'stored events cannot be changed'); END;
CREATE TABLE IF NOT EXISTS files(
    host TEXT NOT NULL, file_id TEXT NOT NULL, path TEXT NOT NULL, offset INTEGER NOT NULL, tail BLOB NOT NULL,
    PRIMARY KEY(host, file_id));
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
"""


class Store:
    def __init__(self, path: Path, read_only: bool = False) -> None:
        self.path = Path(path)
        if read_only:
            self.db = sqlite3.connect(f"{self.path.resolve().as_uri()}?mode=ro", uri=True, isolation_level=None, timeout=30)
        else:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.db = sqlite3.connect(self.path, isolation_level=None, timeout=30)
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=NORMAL")
            self.db.executescript(SCHEMA)
        self.db.row_factory = sqlite3.Row

    def close(self) -> None:
        self.db.close()

    @contextmanager
    def transaction(self):
        """Events and read positions are saved together or not at all."""
        self.db.execute("BEGIN IMMEDIATE")
        try:
            yield
        except BaseException:
            self.db.execute("ROLLBACK")
            raise
        self.db.execute("COMMIT")

    # -- writing -------------------------------------------------------------
    def add(self, events: list[dict]) -> None:
        rows = [[json.dumps(e.get("details") or {}) if c == "details" else e.get(c, 1 if c == "is_primary" else None) for c in COLUMNS] for e in events]
        self.db.executemany(f"INSERT INTO events({', '.join(COLUMNS)}) VALUES({', '.join('?' * len(COLUMNS))})", rows)

    def set_meta(self, key: str, value: str) -> None:
        self.db.execute("INSERT OR REPLACE INTO meta VALUES(?, ?)", (key, value))

    def purge(self, before: str) -> int:
        """Drop events collected before this time. It goes by collection time, because
        an intruder can choose the timestamp written in a log line."""
        keep = self.db.execute("SELECT id FROM events WHERE collected_at >= ? ORDER BY id LIMIT 1", (before,)).fetchone()
        return self.db.execute("DELETE FROM events WHERE id < ?", (keep["id"],) if keep else (2 ** 62,)).rowcount

    # -- reading -------------------------------------------------------------
    def meta(self, key: str) -> str | None:
        row = self.db.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return row["value"] if row else None

    def search(self, *, since: str = "", until: str = "", type: str = "", user: str = "", ip: str = "", host: str = "",
               source: str = "", outcome: str = "", text: str = "", primary: bool = False, limit: int = 50) -> list[dict]:
        """The latest matching events, oldest first. `type` and `user` may use * as a wildcard."""
        where, values = ["1"], []

        def add(clause: str, *given) -> None:
            where.append(clause)
            values.extend(given)
        if since:
            add("timestamp >= ?", since)
        if until:
            add("timestamp <= ?", until)
        if type:
            add("event_type GLOB ?", type)
        if user:
            add("user GLOB ?", user.lower())
        if ip:
            add("(src_ip = ? OR dest_ip = ? OR assigned_ip = ?)", ip, ip, ip)
        if host:
            add("(host = ? OR src_host = ? OR dest_host = ?)", host, host, host)
        if source:
            add("source = ?", source)
        if outcome:
            add("outcome = ?", outcome)
        if text:
            add("instr(lower(raw), ?) > 0", text.lower())
        if primary:
            add("is_primary = 1")
        rows = self.db.execute(f"SELECT * FROM events WHERE {' AND '.join(where)} ORDER BY timestamp DESC, id DESC LIMIT ?", (*values, limit)).fetchall()
        return [{**dict(r), "details": json.loads(r["details"])} for r in reversed(rows)]
