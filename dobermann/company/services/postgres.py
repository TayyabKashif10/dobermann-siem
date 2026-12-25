"""PostgreSQL wire protocol in front of the company's SQLite databases.

Table access is decided by the policy engine for every table a statement
touches, however the statement is written. SQLite reports each one while it
compiles the statement, so SQL injection cannot step outside the account's role.
"""
from __future__ import annotations

import asyncio
import datetime as dt
import hashlib
import random
import re
import sqlite3
import struct
import time

from ..core.host import Service

DATABASES = ("customers", "erp", "hr")
INT8, FLOAT8, TEXT = 20, 701, 25
MAX_ROWS, MAX_SECONDS = 50_000, 10
SETTINGS = {"server_version": "15.6", "transaction_isolation": "read committed", "standard_conforming_strings": "on",
            "client_encoding": "UTF8", "datestyle": "ISO, MDY", "timezone": "UTC", "search_path": "public"}

A = sqlite3
ADMIN_ACTIONS = {A.SQLITE_CREATE_INDEX, A.SQLITE_CREATE_TABLE, A.SQLITE_CREATE_TRIGGER, A.SQLITE_CREATE_VIEW, A.SQLITE_DROP_INDEX,
                 A.SQLITE_DROP_TABLE, A.SQLITE_DROP_TRIGGER, A.SQLITE_DROP_VIEW, A.SQLITE_ALTER_TABLE, A.SQLITE_REINDEX, A.SQLITE_ANALYZE}
HARMLESS = {A.SQLITE_SELECT, A.SQLITE_TRANSACTION, A.SQLITE_RECURSIVE, A.SQLITE_SAVEPOINT}
CATALOG = {"information_schema_tables", "information_schema_columns", "pg_tables", "pg_database", "pragma_table_info"}

REWRITES = [(re.compile(p, re.I), r) for p, r in (
    (r"\binformation_schema\.(tables|columns)\b", r"information_schema_\1"), (r"\bpg_catalog\.", ""), (r"\bpublic\.", ""),
    (r"::\s*\w+(\[\])?", ""), (r"\bilike\b", "LIKE"), (r"\b(current_user|session_user)\b(?!\s*\()", r"\1()"),
    (r"\bsubstring\s*\(", "substr("), (r"\bE(?=$)", ""), (r"\btrue\b", "1"), (r"\bfalse\b", "0"), (r"\$(\d+)", r"?\1"))]


class DbError(Exception):
    def __init__(self, message: str, code: str) -> None:
        super().__init__(message)
        self.code = code


def translate(statement: str) -> str:
    """PostgreSQL spellings to SQLite ones, leaving quoted text alone."""
    parts = re.split(r"('(?:[^']|'')*')", statement)
    for i in range(0, len(parts), 2):
        for pattern, replacement in REWRITES:
            parts[i] = pattern.sub(replacement, parts[i])
    return "".join(parts)


def split_statements(text: str) -> list[str]:
    found, start = [], 0
    for match in re.finditer(r"'(?:[^']|'')*'|--[^\n]*|/\*.*?\*/|;", text, re.S):
        if match[0] == ";":
            found.append(text[start:match.start()])
            start = match.end()
    found.append(text[start:])
    return [s.strip() for s in found if re.sub(r"--[^\n]*|/\*.*?\*/", "", s, flags=re.S).strip()]


class Session:
    """One logged-in connection with its own SQLite handle."""

    def __init__(self, service: "PostgresService", user, database: str) -> None:
        self.user, self.database, self.policy = user, database, service.company.policy
        self.denied = ""
        self.in_transaction = self.failed = False
        path = service.host.vfs.real(f"/var/lib/postgresql/data/{database}.db")
        db = self.db = sqlite3.connect(path, isolation_level=None, check_same_thread=False, timeout=5)
        db.executescript("""
            CREATE TEMP VIEW information_schema_tables AS SELECT 'public' AS table_schema, name AS table_name, 'BASE TABLE' AS table_type
                FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%';
            CREATE TEMP VIEW information_schema_columns AS SELECT 'public' AS table_schema, m.name AS table_name, p.name AS column_name, lower(p.type) AS data_type,
                p.cid + 1 AS ordinal_position FROM sqlite_master m, pragma_table_info(m.name) p WHERE m.type = 'table' AND m.name NOT LIKE 'sqlite_%';
            CREATE TEMP VIEW pg_tables AS SELECT 'public' AS schemaname, name AS tablename, 'postgres' AS tableowner FROM sqlite_master WHERE type = 'table';
            CREATE TEMP VIEW pg_database AS SELECT 'customers' AS datname UNION SELECT 'erp' UNION SELECT 'hr';""")
        functions = {
            ("version", 0): lambda: "PostgreSQL 15.6 (Debian 15.6-0+deb12u1) on x86_64-pc-linux-gnu, 64-bit",
            ("current_user", 0): lambda: user.username, ("session_user", 0): lambda: user.username, ("current_database", 0): lambda: database,
            ("current_schema", 0): lambda: "public", ("now", 0): lambda: dt.datetime.now().isoformat(" ", "seconds"),
            ("inet_server_addr", 0): lambda: service.host.ip, ("pg_sleep", 1): self._sleep, ("chr", 1): chr, ("ascii", 1): lambda s: ord(s[0]),
            ("md5", 1): lambda s: hashlib.md5(str(s).encode()).hexdigest(), ("left", 2): lambda s, n: str(s)[:n],
            ("concat", -1): lambda *v: "".join("" if x is None else str(x) for x in v)}
        for (name, count), function in functions.items():
            db.create_function(name, count, function)
        db.execute("PRAGMA synchronous=OFF")
        db.setlimit(sqlite3.SQLITE_LIMIT_ATTACHED, 0)
        db.set_authorizer(self._authorize)
        self.deadline = 0.0
        db.set_progress_handler(lambda: time.monotonic() > self.deadline, 20_000)

    @staticmethod
    def _sleep(seconds) -> str:
        time.sleep(min(max(float(seconds), 0), MAX_SECONDS))
        return ""

    def _authorize(self, action, first, second, schema, trigger) -> int:
        if action in HARMLESS:
            return sqlite3.SQLITE_OK
        if action == sqlite3.SQLITE_FUNCTION:
            return sqlite3.SQLITE_DENY if second in ("load_extension", "fts3_tokenizer", "writefile", "readfile") else sqlite3.SQLITE_OK
        if action == sqlite3.SQLITE_PRAGMA:
            return sqlite3.SQLITE_OK if first == "table_info" else sqlite3.SQLITE_DENY
        if action == sqlite3.SQLITE_READ:
            if not first or first in CATALOG or first.startswith("sqlite_"):
                return sqlite3.SQLITE_OK
            wanted = "db.read"
        elif action in (sqlite3.SQLITE_INSERT, sqlite3.SQLITE_UPDATE, sqlite3.SQLITE_DELETE):
            wanted = "db.admin" if first.startswith("sqlite_") else "db.write"
        elif action in ADMIN_ACTIONS:
            wanted = "db.admin"
        else:                                       # ATTACH, DETACH, virtual tables, temporary objects
            self.denied = "this operation"
            return sqlite3.SQLITE_DENY
        if self.policy.authorize(self.user, wanted, f"{self.database}.{first}", quiet=True):
            return sqlite3.SQLITE_OK
        self.denied = f"table {first}"
        return sqlite3.SQLITE_DENY

    def run(self, statement: str, values: list | None = None) -> tuple[list[str], list[tuple], str]:
        """Returns (columns, rows, command tag). Runs in a worker thread."""
        word = (re.match(r"\s*(?:--[^\n]*\n|/\*.*?\*/|\s)*(\w+)", statement, re.S) or [None, ""])[1].upper()
        if self.failed and word not in ("ROLLBACK", "ABORT", "COMMIT", "END"):
            raise DbError("current transaction is aborted, commands ignored until end of transaction block", "25P02")
        if word in ("BEGIN", "START"):
            if not self.in_transaction:
                self.db.execute("BEGIN")
            self.in_transaction = True
            return [], [], "BEGIN"
        if word in ("COMMIT", "END", "ROLLBACK", "ABORT"):
            undo = self.failed or word in ("ROLLBACK", "ABORT")
            if self.in_transaction:
                self.db.execute("ROLLBACK" if undo else "COMMIT")
            self.in_transaction = self.failed = False
            return [], [], "ROLLBACK" if undo else "COMMIT"
        if word in ("SET", "RESET", "DISCARD", "DEALLOCATE"):
            return [], [], word
        if word == "SHOW":
            name = statement.split(None, 1)[1].strip(" ;").lower().replace("transaction isolation level", "transaction_isolation")
            return [name], [(SETTINGS.get(name, ""),)], "SHOW"
        self.denied, self.deadline = "", time.monotonic() + MAX_SECONDS
        try:
            cursor = self.db.execute(translate(statement), {str(i): v for i, v in enumerate(values, 1)} if values else ())
            columns = [c[0] for c in cursor.description or []]
            rows = cursor.fetchmany(MAX_ROWS) if columns else []
        except (sqlite3.Error, sqlite3.Warning, ValueError, OverflowError) as problem:
            self.failed = self.in_transaction
            text = str(problem)
            if self.denied:
                raise DbError(f"permission denied for {self.denied}", "42501") from None
            if "no such table" in text:
                raise DbError(f'relation "{text.split(": ")[-1]}" does not exist', "42P01") from None
            if "no such column" in text:
                raise DbError(f'column "{text.split(": ")[-1]}" does not exist', "42703") from None
            if "interrupted" in text:
                raise DbError("canceling statement due to statement timeout", "57014") from None
            if "syntax error" in text or "incomplete input" in text or "unrecognized token" in text:
                raise DbError(text.replace("near ", "syntax error at or near ").replace(": syntax error", ""), "42601") from None
            raise DbError(text, "XX000") from None
        tag = f"SELECT {len(rows)}" if columns and word not in ("INSERT", "UPDATE", "DELETE") else \
            f"INSERT 0 {cursor.rowcount}" if word == "INSERT" else f"{word} {cursor.rowcount}" if word in ("UPDATE", "DELETE") else word
        return columns, rows, tag

    @property
    def status(self) -> bytes:
        return b"E" if self.failed else b"T" if self.in_transaction else b"I"


def packet(kind: bytes, body: bytes = b"") -> bytes:
    return kind + struct.pack(">I", len(body) + 4) + body


def error_packet(message: str, code: str, severity: str = "ERROR") -> bytes:
    return packet(b"E", b"".join(k + v.encode("utf-8", "replace") + b"\0" for k, v in ((b"S", severity), (b"V", severity), (b"C", code), (b"M", message))) + b"\0")


def describe(columns: list[str], rows: list[tuple]) -> bytes:
    if not columns:
        return packet(b"n")
    body = struct.pack(">H", len(columns))
    for i, name in enumerate(columns):
        sample = next((r[i] for r in rows if r[i] is not None), None)
        oid, size = (INT8, 8) if isinstance(sample, int) else (FLOAT8, 8) if isinstance(sample, float) else (TEXT, -1)
        if any(isinstance(r[i], str) for r in rows):
            oid, size = TEXT, -1
        body += name.encode() + b"\0" + struct.pack(">IHIhih", 0, 0, oid, size, -1, 0)
    return packet(b"T", body)


def data_rows(rows: list[tuple]) -> bytes:
    out = []
    for row in rows:
        body = struct.pack(">H", len(row))
        for value in row:
            if value is None:
                body += struct.pack(">i", -1)
            else:
                raw = value if isinstance(value, bytes) else str(value).encode("utf-8", "replace")
                body += struct.pack(">i", len(raw)) + raw
        out.append(packet(b"D", body))
    return b"".join(out)


class PostgresService(Service):
    name, program, run_as = "postgres", "/usr/lib/postgresql/15/bin/postgres", "postgres"

    async def open(self) -> None:
        self.servers = [await self.company.fabric.listen_stream(self.host.name, self.port, self.serve)]

    def write_log(self, level: str, message: str, who: str, src: str, pid: int) -> None:
        stamp = time.strftime("%Y-%m-%d %H:%M:%S")
        self.host.log.raw("postgresql/postgresql.log", f"{stamp} [{pid}] {who} {src} {level}:  {message}")

    async def serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        src, sport = writer.get_extra_info("peername")[:2]
        while True:                                 # start-up, possibly after an SSL question
            size = struct.unpack(">I", await reader.readexactly(4))[0]
            if not 8 <= size <= 10_000:
                return
            body = await reader.readexactly(size - 4)
            version = struct.unpack(">I", body[:4])[0]
            if version in (80877103, 80877104):
                writer.write(b"N")
                continue
            if version == 80877102:
                return                              # cancel request
            break
        words = body[4:].split(b"\0")
        options = {k.decode(): v.decode("utf-8", "replace") for k, v in zip(words[::2], words[1::2]) if k}
        name = options.get("user", "")
        database = options.get("database") or name
        pid, where = random.randint(1000, 60000), f"{src}({sport})"
        log = lambda level, message: self.write_log(level, message, f"{name}@{database}", where, pid)

        async def refuse(message: str, code: str) -> None:
            log("FATAL", message)
            writer.write(error_packet(message, code, "FATAL"))
            await writer.drain()

        writer.write(packet(b"R", struct.pack(">I", 3)))
        kind, data = await self.message(reader)
        if kind != b"p":
            return
        result = self.company.directory.authenticate(name, data.rstrip(b"\0").decode("utf-8", "replace"), "postgres", self.host.name, src)
        user = result.user
        if not result.ok:
            return await refuse(f'password authentication failed for user "{name}"', "28P01")
        if database not in DATABASES:
            return await refuse(f'database "{database}" does not exist', "3D000")
        if not self.company.policy.authorize(user, "db.connect", database):
            return await refuse(f'permission denied for database "{database}"', "42501")
        log("LOG", f"connection authorized: user={name} database={database} application_name={options.get('application_name', '')}")
        writer.write(packet(b"R", struct.pack(">I", 0)))
        for key in ("server_version", "client_encoding", "standard_conforming_strings", "datestyle", "timezone"):
            shown = {"datestyle": "DateStyle", "timezone": "TimeZone"}.get(key, key)
            writer.write(packet(b"S", shown.encode() + b"\0" + SETTINGS[key].encode() + b"\0"))
        writer.write(packet(b"K", struct.pack(">II", pid, random.getrandbits(32))) + packet(b"Z", b"I"))

        session = Session(self, user, database)
        live = self.company.sessions.open(user.username, "postgres", self.host.name, src, writer.close)
        try:
            await self.converse(reader, writer, session, live, log)
        finally:
            live.close = None
            self.company.sessions.end(live)
            session.db.close()
            log("LOG", "disconnection")

    @staticmethod
    async def message(reader) -> tuple[bytes, bytes]:
        kind = await reader.readexactly(1)
        size = struct.unpack(">I", await reader.readexactly(4))[0]
        if size > 2 ** 22:
            raise ConnectionError("message too large")
        return kind, await reader.readexactly(size - 4)

    async def converse(self, reader, writer, session: Session, live, log) -> None:
        prepared: dict[bytes, tuple[str, list[int]]] = {}
        portals: dict[bytes, dict] = {}
        skipping = False

        async def run(statement: str, values: list | None = None):
            live.seen = time.time()
            log("LOG", f"statement: {statement}" + (f" parameters: {values}" if values else ""))
            return await asyncio.to_thread(session.run, statement, values)

        async def result_of(portal: dict):
            if portal["result"] is None:
                portal["result"] = await run(portal["query"], portal["values"]) if portal["query"].strip() else ([], [], "")
            return portal["result"]

        while True:
            kind, data = await self.message(reader)
            if kind == b"X":
                return
            if skipping and kind != b"S":
                continue
            try:
                if kind == b"Q":
                    statements = split_statements(data.rstrip(b"\0").decode("utf-8", "replace"))
                    if not statements:
                        writer.write(packet(b"I"))
                    try:
                        for statement in statements:
                            columns, rows, tag = await run(statement)
                            writer.write((describe(columns, rows) + data_rows(rows) if columns else b"") + packet(b"C", tag.encode() + b"\0"))
                    finally:
                        pass
                    writer.write(packet(b"Z", session.status))
                elif kind == b"P":
                    name, query, rest = data.split(b"\0", 2)
                    count = struct.unpack(">H", rest[:2])[0]
                    prepared[name] = (query.decode("utf-8", "replace").strip().rstrip(";"), list(struct.unpack(f">{count}I", rest[2:2 + 4 * count])))
                    writer.write(packet(b"1"))
                elif kind == b"B":
                    portal, statement, rest = data.split(b"\0", 2)
                    query, types = prepared[statement]
                    portals[portal] = {"query": query, "values": self.bind(rest, types), "result": None}
                    writer.write(packet(b"2"))
                elif kind == b"D":
                    which, name = data[:1], data[1:].rstrip(b"\0")
                    if which == b"P":
                        columns, rows, _ = await result_of(portals[name])
                        writer.write(describe(columns, rows))
                    else:
                        query, _ = prepared[name]
                        count = max([int(n) for n in re.findall(r"\$(\d+)", query)], default=0)
                        writer.write(packet(b"t", struct.pack(f">H{count}I", count, *[TEXT] * count)))
                        columns = []
                        if re.match(r"\s*(select|with|values)\b", query, re.I):
                            columns = (await run(f"SELECT * FROM ({query}) LIMIT 0", [None] * count))[0]
                        writer.write(describe(columns, []))
                elif kind == b"E":
                    columns, rows, tag = await result_of(portals[data.split(b"\0", 1)[0]])
                    writer.write(data_rows(rows) + (packet(b"C", tag.encode() + b"\0") if tag else packet(b"I")))
                elif kind == b"C":
                    (prepared if data[:1] == b"S" else portals).pop(data[1:].rstrip(b"\0"), None)
                    writer.write(packet(b"3"))
                elif kind == b"S":
                    skipping = False
                    writer.write(packet(b"Z", session.status))
                elif kind != b"H":
                    raise DbError("unsupported message", "08P01")
            except (DbError, KeyError, struct.error) as problem:
                code = getattr(problem, "code", "26000")
                log("ERROR", str(problem))
                writer.write(error_packet(str(problem), code))
                if kind == b"Q":
                    writer.write(packet(b"Z", session.status))
                else:
                    skipping = True
            await writer.drain()

    @staticmethod
    def bind(rest: bytes, types: list[int]) -> list:
        count = struct.unpack(">H", rest[:2])[0]
        formats = struct.unpack(f">{count}H", rest[2:2 + 2 * count])
        at = 2 + 2 * count
        total = struct.unpack(">H", rest[at:at + 2])[0]
        at, values = at + 2, []
        for i in range(total):
            size = struct.unpack(">i", rest[at:at + 4])[0]
            at += 4
            if size < 0:
                values.append(None)
                continue
            raw = rest[at:at + size]
            at += size
            binary = (formats[i] if len(formats) > 1 else formats[0] if formats else 0) == 1
            oid = types[i] if i < len(types) else 0
            if binary and oid in (20, 21, 23, 16):
                values.append(int.from_bytes(raw, "big", signed=True))
            elif binary and oid in (700, 701):
                values.append(struct.unpack(">f" if size == 4 else ">d", raw)[0])
            else:
                text = raw.decode("utf-8", "replace")
                values.append(int(text) if oid in (20, 21, 23) else text)
        return values
