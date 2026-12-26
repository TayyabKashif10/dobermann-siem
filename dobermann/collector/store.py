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
INSERT_EVENT = f"INSERT INTO events({', '.join(COLUMNS)}) VALUES({', '.join('?' * len(COLUMNS))})"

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


def event_from_row(row: sqlite3.Row) -> dict:
    """Restore a stored event and decode its structured details."""
    return {**dict(row), "details": json.loads(row["details"])}


class Store:
    def __init__(self, path: Path, read_only: bool = False) -> None:
        """Open an event database, creating the schema for writable connections."""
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
        """Close this thread's event database connection."""
        self.db.close()

    @contextmanager
    def transaction(self):
        """Events and read positions are saved together or not at all."""
        self.db.execute("BEGIN IMMEDIATE")
        try:
            yield
            self.db.execute("COMMIT")
        except BaseException:
            if self.db.in_transaction:
                self.db.execute("ROLLBACK")
            raise

    # -- writing -------------------------------------------------------------
    def add(self, events: list[dict]) -> None:
        """Append events using the store's defaults and JSON details format."""
        rows = []
        for event in events:
            # Fill the defaults before putting values into SQLite column order.
            values = {"is_primary": 1, **event}
            values["details"] = json.dumps(event.get("details") or {})
            rows.append(tuple(values.get(column) for column in COLUMNS))
        self.db.executemany(INSERT_EVENT, rows)

    def set_meta(self, key: str, value: str) -> None:
        """Insert or replace a collector metadata value."""
        self.db.execute("INSERT OR REPLACE INTO meta VALUES(?, ?)", (key, value))

    def purge(self, before: str) -> int:
        """Drop events collected before this time. It goes by collection time, because
        an intruder can choose the timestamp written in a log line."""
        keep = self.db.execute("SELECT id FROM events WHERE collected_at >= ? ORDER BY id LIMIT 1", (before,)).fetchone()
        return self.db.execute("DELETE FROM events WHERE id < ?", (keep["id"],) if keep else (2 ** 62,)).rowcount

    # -- reading -------------------------------------------------------------
    def meta(self, key: str) -> str | None:
        """Read a collector metadata value, returning None if absent."""
        row = self.db.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return row["value"] if row else None

    def search(self, *, since: str = "", until: str = "", type: str = "", user: str = "", ip: str = "", host: str = "",
               source: str = "", outcome: str = "", text: str = "", primary: bool = False, limit: int = 50) -> list[dict]:
        """The latest matching events, oldest first. `type` and `user` may use * as a wildcard."""
        where, values = ["1"], []
        # Bind the search values separately from the fixed SQL clauses.
        for value, clause in (
            (since, "timestamp >= ?"),
            (until, "timestamp <= ?"),
            (type, "event_type GLOB ?"),
            (user and user.lower(), "user GLOB ?"),
            (source, "source = ?"),
            (outcome, "outcome = ?"),
            (text and text.lower(), "instr(lower(raw), ?) > 0"),
        ):
            if value:
                where.append(clause)
                values.append(value)
        if ip:
            where.append("(src_ip = ? OR dest_ip = ? OR assigned_ip = ?)")
            values.extend((ip, ip, ip))
        if host:
            where.append("(host = ? OR src_host = ? OR dest_host = ?)")
            values.extend((host, host, host))
        if primary:
            where.append("is_primary = 1")

        # Limit the newest matching rows, then display them in chronological order.
        rows = self.db.execute(
            f"SELECT * FROM events WHERE {' AND '.join(where)} ORDER BY timestamp DESC, id DESC LIMIT ?",
            (*values, limit),
        ).fetchall()
        return [event_from_row(row) for row in reversed(rows)]
