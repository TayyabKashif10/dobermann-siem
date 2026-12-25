"""Redis protocol cache. It holds portal sessions and API tokens, and asks for no password."""
from __future__ import annotations

import asyncio
import fnmatch
import time

from ..core.host import Service


class RedisService(Service):
    name, program, run_as = "redis", "/usr/bin/redis-server 0.0.0.0:6379", "redis"

    async def open(self) -> None:
        self.data: dict[str, object] = getattr(self, "data", {})
        self.expiry: dict[str, float] = getattr(self, "expiry", {})
        self.servers = [await self.company.fabric.listen_stream(self.host.name, self.port, self.serve)]

    def _password(self) -> str:
        path = "/etc/redis/redis.conf"
        text = self.host.vfs.read_text(path) if self.host.vfs.exists(path) else ""
        return next((l.split(None, 1)[1].strip() for l in text.splitlines() if l.startswith("requirepass ")), "")

    async def serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        src, sport = writer.get_extra_info("peername")[:2]
        needed = self._password()
        while True:
            head = await reader.readline()
            if not head:
                return
            if head[:1] == b"*":
                args = []
                for _ in range(min(int(head[1:]), 1024)):
                    size = int((await reader.readline())[1:])
                    if size > 2 ** 20:
                        return
                    args.append((await reader.readexactly(size + 2))[:-2].decode("utf-8", "replace"))
            else:
                args = head.decode("utf-8", "replace").split()
            if not args:
                continue
            command = args[0].upper()
            self.host.log.raw("redis/redis.log", f"{time.time():.6f} [0 {src}:{sport}] " + " ".join(f'"{a[:120]}"' for a in args))
            if command == "AUTH":
                ok = bool(needed) and args[-1] == needed
                writer.write(b"+OK\r\n" if ok else b"-ERR invalid password or no password is set\r\n")
                needed = "" if ok else needed
            elif needed and command != "QUIT":
                writer.write(b"-NOAUTH Authentication required.\r\n")
            else:
                try:
                    reply = self.run(command, args[1:])
                except (IndexError, ValueError, TypeError, AttributeError):
                    reply = Exception(f"ERR wrong number or type of arguments for '{command.lower()}' command")
                writer.write(self.encode(reply))
            await writer.drain()
            if command == "QUIT":
                return

    def encode(self, value) -> bytes:
        if value is None:
            return b"$-1\r\n"
        if isinstance(value, Exception):
            return f"-{value}\r\n".encode()
        if isinstance(value, bool) or value == "OK" or value == "PONG":
            return f"+{value}\r\n".encode()
        if isinstance(value, int):
            return b":%d\r\n" % value
        if isinstance(value, (list, tuple)):
            return b"*%d\r\n" % len(value) + b"".join(self.encode(str(v)) for v in value)
        raw = str(value).encode()
        return b"$%d\r\n%s\r\n" % (len(raw), raw)

    def _live(self, key: str) -> bool:
        if key in self.expiry and time.time() > self.expiry[key]:
            self.data.pop(key, None)
            self.expiry.pop(key, None)
        return key in self.data

    def run(self, command: str, a: list[str]):
        data = self.data
        if command == "PING":
            return a[0] if a else "PONG"
        if command == "SET":
            data[a[0]] = a[1]
            self.expiry.pop(a[0], None)
            options = [x.upper() for x in a[2:]]
            if "EX" in options:
                self.expiry[a[0]] = time.time() + int(a[2 + options.index("EX") + 1])
            return "OK"
        if command == "GET":
            return data[a[0]] if self._live(a[0]) else None
        if command == "DEL":
            return sum(data.pop(k, None) is not None for k in a)
        if command == "EXISTS":
            return sum(self._live(k) for k in a)
        if command == "KEYS":
            return [k for k in list(data) if self._live(k) and fnmatch.fnmatchcase(k, a[0])]
        if command == "EXPIRE":
            if self._live(a[0]):
                self.expiry[a[0]] = time.time() + int(a[1])
                return 1
            return 0
        if command == "TTL":
            return int(self.expiry[a[0]] - time.time()) if self._live(a[0]) and a[0] in self.expiry else -1 if a[0] in data else -2
        if command == "TYPE":
            return {dict: "hash", list: "list"}.get(type(data.get(a[0])), "string") if self._live(a[0]) else "none"
        if command == "HSET":
            data.setdefault(a[0], {}).update(zip(a[1::2], a[2::2]))
            return len(a) // 2
        if command == "HGET":
            return data.get(a[0], {}).get(a[1])
        if command == "HGETALL":
            return [x for pair in data.get(a[0], {}).items() for x in pair]
        if command == "LPUSH":
            data.setdefault(a[0], [])[:0] = reversed(a[1:])
            return len(data[a[0]])
        if command == "LRANGE":
            stop = int(a[2])
            return data.get(a[0], [])[int(a[1]): None if stop == -1 else stop + 1]
        if command == "DBSIZE":
            return len(data)
        if command in ("FLUSHALL", "FLUSHDB"):
            data.clear()
            self.expiry.clear()
            return "OK"
        if command == "INFO":
            return f"# Server\r\nredis_version:7.0.15\r\nos:Linux 6.1.0-28-amd64 x86_64\r\n# Keyspace\r\ndb0:keys={len(data)},expires={len(self.expiry)}\r\n"
        if command == "CONFIG" and a[0].upper() == "GET":
            return ["dir", "/var/lib/redis"] if a[1] == "dir" else ["dbfilename", "dump.rdb"] if a[1] == "dbfilename" else []
        if command in ("SELECT", "CLIENT", "QUIT"):
            return "OK"
        if command == "COMMAND":
            return []
        return Exception(f"ERR unknown command '{command.lower()}'")
