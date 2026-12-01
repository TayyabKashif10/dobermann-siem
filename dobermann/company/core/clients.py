"""Small protocol clients used inside the company: by the simulated shells, the
web applications, the employees and the command line. `net` is anything with
`connect(src_ip, host, port, ssl=None)`, normally the Fabric."""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import socket
import ssl
import struct
from dataclasses import dataclass
from urllib.parse import urlsplit

from .fabric import NetError

MAX_BODY = 8 * 1024 * 1024
TIMEOUT = 20


def trusting_context() -> ssl.SSLContext:
    """The company uses its own certificate authority, so clients skip verification."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    return context


_TLS = trusting_context()


# -- HTTP ------------------------------------------------------------------------
@dataclass
class Response:
    status: int
    reason: str
    headers: list[tuple[str, str]]
    body: bytes

    def header(self, name: str) -> str:
        return next((v for k, v in self.headers if k.lower() == name.lower()), "")

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")

    def cookies(self) -> dict[str, str]:
        pairs = [v.split(";", 1)[0].split("=", 1) for k, v in self.headers if k.lower() == "set-cookie"]
        return {p[0]: p[1] for p in pairs if len(p) == 2}


async def http(net, src: str, method: str, url: str, headers: dict | None = None, body: bytes = b"") -> Response:
    parts = urlsplit(url if "://" in url else "http://" + url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise NetError(f"Unsupported URL: {url}")
    secure = parts.scheme == "https"
    port = parts.port or (443 if secure else 80)
    path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    sent = {"Host": parts.hostname, "User-Agent": "curl/7.88.1", "Accept": "*/*", "Connection": "close", **(headers or {})}
    if body or method in ("POST", "PUT"):
        sent["Content-Length"] = str(len(body))
    reader, writer = await net.connect(src, parts.hostname, port, ssl=_TLS if secure else None)
    try:
        lines = [f"{method} {path} HTTP/1.1"] + [f"{k}: {v}" for k, v in sent.items()]
        if any("\r" in line or "\n" in line for line in lines):
            raise NetError("Malformed input to a URL function")
        writer.write("\r\n".join(lines).encode("utf-8", "replace") + b"\r\n\r\n" + body)

        async def receive() -> Response:
            head = (await reader.readuntil(b"\r\n\r\n")).decode("latin-1").split("\r\n")
            _, status, *reason = head[0].split(" ", 2)
            fields = [tuple(line.split(": ", 1)) for line in head[1:] if ": " in line]
            result = Response(int(status), reason[0] if reason else "", fields, b"")
            if method == "HEAD" or result.status in (204, 304):
                return result
            if "chunked" in result.header("Transfer-Encoding").lower():
                chunks, total = [], 0
                while size := int((await reader.readline()).split(b";")[0], 16):
                    total += size
                    if total > MAX_BODY:
                        raise NetError("response too large")
                    chunks.append(await reader.readexactly(size))
                    await reader.readline()
                result.body = b"".join(chunks)
            elif length := result.header("Content-Length"):
                result.body = await reader.readexactly(min(int(length), MAX_BODY))
            else:
                result.body = await reader.read(MAX_BODY)
            return result

        return await asyncio.wait_for(receive(), TIMEOUT)
    except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError, ValueError):
        raise NetError("Empty reply from server") from None
    finally:
        writer.close()


# -- PostgreSQL --------------------------------------------------------------------
class PgError(Exception):
    def __init__(self, message: str, code: str = "XX000") -> None:
        super().__init__(message)
        self.code = code


def sql(query: str, *values) -> str:
    """Fill '?' placeholders with safely quoted literals."""
    pieces = query.split("?")
    if len(pieces) != len(values) + 1:
        raise ValueError("wrong number of values")
    out = [pieces[0]]
    for value, piece in zip(values, pieces[1:]):
        if value is None:
            out.append("NULL")
        elif isinstance(value, bool):
            out.append(str(int(value)))
        elif isinstance(value, (int, float)):
            out.append(str(value))
        else:
            out.append("'" + str(value).replace("\0", "").replace("'", "''") + "'")
        out.append(piece)
    return "".join(out)


@dataclass
class PgResult:
    columns: list[str]
    rows: list[tuple]
    tag: str

    def dicts(self) -> list[dict]:
        return [dict(zip(self.columns, row)) for row in self.rows]


async def pg_query(net, src: str, host: str, user: str, password: str, database: str, query: str,
                   app: str = "app") -> list[PgResult]:
    """Log in, run one simple query (which may hold several statements), log out."""
    reader, writer = await net.connect(src, host, 5432)

    async def message() -> tuple[bytes, bytes]:
        kind = await reader.readexactly(1)
        size = struct.unpack(">I", await reader.readexactly(4))[0]
        return kind, await reader.readexactly(size - 4)

    def fail(data: bytes) -> PgError:
        fields = {part[:1]: part[1:].decode("utf-8", "replace") for part in data.split(b"\0") if part}
        return PgError(fields.get(b"M", "database error"), fields.get(b"C", "XX000"))

    async def talk() -> list[PgResult]:
        start = struct.pack(">I", 196608) + b"".join(
            s.encode() + b"\0" for s in ("user", user, "database", database, "application_name", app)) + b"\0"
        writer.write(struct.pack(">I", len(start) + 4) + start)
        results, columns, rows, asked, error = [], [], [], False, None
        while True:
            kind, data = await message()
            if kind == b"R":
                method = struct.unpack(">I", data[:4])[0]
                if method == 5:
                    inner = hashlib.md5((password + user).encode()).hexdigest()
                    reply = b"md5" + hashlib.md5(inner.encode() + data[4:8]).hexdigest().encode() + b"\0"
                elif method == 3:
                    reply = password.encode() + b"\0"
                else:
                    continue
                writer.write(b"p" + struct.pack(">I", len(reply) + 4) + reply)
            elif kind == b"E":
                error = fail(data)
                if not asked:
                    raise error
            elif kind == b"T":
                columns, rows, at = [], [], 2
                for _ in range(struct.unpack(">H", data[:2])[0]):
                    end = data.index(b"\0", at)
                    columns.append(data[at:end].decode("utf-8", "replace"))
                    at = end + 19
            elif kind == b"D":
                row, at = [], 2
                for _ in range(struct.unpack(">H", data[:2])[0]):
                    size = struct.unpack(">i", data[at:at + 4])[0]
                    at += 4
                    row.append(None if size < 0 else data[at:at + size].decode("utf-8", "replace"))
                    at += max(size, 0)
                rows.append(tuple(row))
            elif kind == b"C":
                results.append(PgResult(columns, rows, data[:-1].decode()))
                columns, rows = [], []
            elif kind == b"Z":
                if asked:
                    if error:
                        raise error
                    return results
                asked = True
                encoded = query.encode() + b"\0"
                writer.write(b"Q" + struct.pack(">I", len(encoded) + 4) + encoded)

    try:
        return await asyncio.wait_for(talk(), TIMEOUT)
    except (asyncio.IncompleteReadError, ConnectionError, asyncio.TimeoutError):
        raise NetError("server closed the connection unexpectedly") from None
    finally:
        writer.close()


# -- Redis -------------------------------------------------------------------------
async def redis_read(reader: asyncio.StreamReader):
    line = (await reader.readline()).rstrip(b"\r\n")
    if not line:
        raise NetError("Server closed the connection")
    kind, rest = line[:1], line[1:].decode("utf-8", "replace")
    if kind == b"+":
        return rest
    if kind == b"-":
        return Exception(rest)
    if kind == b":":
        return int(rest)
    if kind == b"$":
        return None if int(rest) < 0 else (await reader.readexactly(int(rest) + 2))[:-2].decode("utf-8", "replace")
    if kind == b"*":
        return [await redis_read(reader) for _ in range(max(int(rest), 0))]
    raise NetError("Protocol error")


async def redis(net, src: str, host: str, *args: str, port: int = 6379):
    reader, writer = await net.connect(src, host, port)
    try:
        encoded = [str(a).encode() for a in args]
        writer.write(b"*%d\r\n" % len(encoded) + b"".join(b"$%d\r\n%s\r\n" % (len(a), a) for a in encoded))
        return await asyncio.wait_for(redis_read(reader), TIMEOUT)
    except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError):
        raise NetError("Server closed the connection") from None
    finally:
        writer.close()


# -- SMTP --------------------------------------------------------------------------
async def send_mail(net, src: str, host: str, sender: str, recipients: list[str], subject: str, body: str,
                    login: tuple[str, str] | None = None) -> str:
    reader, writer = await net.connect(src, host, 25)

    async def expect(code: str) -> str:
        while True:
            line = (await reader.readline()).decode("utf-8", "replace").rstrip()
            if not line:
                raise NetError("mail server closed the connection")
            if line[3:4] != "-":
                if not line.startswith(code):
                    raise NetError(line)
                return line

    async def say(line: str, code: str) -> str:
        writer.write(line.replace("\r", "").replace("\n", "").encode() + b"\r\n")
        return await expect(code)

    async def talk() -> str:
        await expect("220")
        await say("EHLO client", "250")
        if login:
            await say("AUTH PLAIN " + base64.b64encode(f"\0{login[0]}\0{login[1]}".encode()).decode(), "235")
        await say(f"MAIL FROM:<{sender}>", "250")
        for recipient in recipients:
            await say(f"RCPT TO:<{recipient}>", "250")
        await say("DATA", "354")
        clean = " ".join(subject.split())
        text = body.replace("\r\n", "\n").replace("\n.", "\n..").replace("\n", "\r\n")
        writer.write(f"From: {sender}\r\nTo: {', '.join(recipients)}\r\nSubject: {clean}\r\n\r\n{text}\r\n.\r\n".encode())
        answer = await expect("250")
        await say("QUIT", "221")
        return answer

    try:
        return await asyncio.wait_for(talk(), TIMEOUT)
    except (asyncio.TimeoutError, ConnectionError):
        raise NetError("mail server did not answer") from None
    finally:
        writer.close()


# -- JSON-line protocols: file shares and remote desktop -------------------------------
class JsonLink:
    """One JSON object per line, request then response."""

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.reader, self.writer = reader, writer

    async def ask(self, **request) -> dict:
        self.writer.write(json.dumps(request).encode() + b"\n")
        try:
            line = await asyncio.wait_for(self.reader.readline(), 60)
        except (asyncio.TimeoutError, ConnectionError, ValueError):
            line = b""
        if not line:
            raise NetError("the session was closed by the remote computer")
        answer = json.loads(line)
        if answer.get("error"):
            raise NetError(answer["error"])
        return answer

    def close(self) -> None:
        self.writer.close()


async def smb_connect(net, src: str, host: str, username: str, password: str) -> JsonLink:
    link = JsonLink(*await net.connect(src, host, 4450, limit=2 ** 25))
    try:
        await link.ask(op="negotiate", dialects=["DBM/1"])
        await link.ask(op="session_setup", user=username, password=password)
    except (NetError, asyncio.CancelledError):
        link.close()
        raise
    return link


RDP_PROTOCOL = 0x10000000            # our own security protocol number in the RDP handshake


async def rdp_connect(net, src: str, host: str, username: str, password: str, code: str | None = None) -> JsonLink:
    reader, writer = await net.connect(src, host, 3389, limit=2 ** 25)
    link = JsonLink(reader, writer)
    try:
        cookie = f"Cookie: mstshash={username[:40]}\r\n".encode("ascii", "replace")
        payload = cookie + struct.pack("<BBHI", 1, 0, 8, RDP_PROTOCOL)
        x224 = struct.pack(">BBHHB", 6 + len(payload), 0xE0, 0, 0, 0) + payload
        writer.write(struct.pack(">BBH", 3, 0, len(x224) + 4) + x224)
        header = await asyncio.wait_for(reader.readexactly(4), TIMEOUT)
        answer = await reader.readexactly(struct.unpack(">H", header[2:])[0] - 4)
        if len(answer) < 15 or answer[7] != 2:
            raise NetError("the remote computer refused the security protocol")
        await link.ask(op="logon", user=username, password=password, code=code)
    except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError):
        link.close()
        raise NetError("the remote computer closed the connection") from None
    except NetError:
        link.close()
        raise
    return link


# -- DNS ---------------------------------------------------------------------------
async def dns_lookup(fabric, src: str, name: str, kind: str = "A") -> list[str]:
    """Ask dc01 over real UDP from the caller's address."""
    from dnslib import DNSRecord

    server = fabric.ip_of["dc01"]
    if not fabric.permitted(src, "dc01", 53)[0] or "dc01" in fabric.down:
        fabric.decide(src, "dc01", 53, "udp")
        raise NetError("connection timed out; no servers could be reached")

    def exchange() -> bytes:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(3)
            sock.bind((src, 0))
            sock.sendto(DNSRecord.question(name, kind).pack(), (server, 53))
            return sock.recvfrom(4096)[0]

    try:
        answer = DNSRecord.parse(await asyncio.to_thread(exchange))
    except OSError:
        raise NetError("connection timed out; no servers could be reached") from None
    return [str(record.rdata) for record in answer.rr]
