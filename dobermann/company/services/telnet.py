"""Telnet on the firewall and switch: clear text, as old equipment still does it."""
from __future__ import annotations

import asyncio
import json
import time

from ..core.host import Service
from ..shell.base import ShellIO
from ..shell.device import DeviceCli

IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240
ECHO = 1


class TelnetIO(ShellIO):
    interactive = True

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, idle: float) -> None:
        self.reader, self.writer, self.idle = reader, writer, idle
        self.session = None

    async def write(self, text: str) -> None:
        self.writer.write(text.replace("\n", "\r\n").encode("utf-8", "replace").replace(b"\xff", b"\xff\xff"))
        await self.writer.drain()

    async def _byte(self) -> int | None:
        data = await asyncio.wait_for(self.reader.read(1), self.idle)
        return data[0] if data else None

    async def readline(self, prompt: str = "", echo: bool = True) -> str | None:
        if not echo:
            self.writer.write(bytes([IAC, WILL, ECHO]))
        await self.write(prompt)
        line = bytearray()
        while (byte := await self._byte()) is not None:
            if byte == IAC:
                command = await self._byte()
                if command in (DO, DONT, WILL, WONT):
                    await self._byte()
                elif command == SB:
                    while (byte := await self._byte()) not in (SE, None):
                        pass
            elif byte == 10:
                if not echo:
                    self.writer.write(bytes([IAC, WONT, ECHO]))
                    await self.write("\n")
                if self.session:
                    self.session.seen = time.time()
                return line.decode("utf-8", "replace")
            elif byte in (8, 127):
                del line[-1:]
            elif byte not in (0, 13) and len(line) < 1000:
                line.append(byte)
        return None


class TelnetService(Service):
    name, program = "telnet", "telnetd"

    async def open(self) -> None:
        self.servers = [await self.company.fabric.listen_stream(self.host.name, self.port, self.serve)]

    def local_login(self, username: str, password: str) -> bool:
        path = "/config/local-users.json"
        users = json.loads(self.host.vfs.read_text(path)) if self.host.vfs.exists(path) else {}
        return username in users and users[username] == password

    async def serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        src, company, log = writer.get_extra_info("peername")[0], self.company, self.host.log
        io = TelnetIO(reader, writer, self.company.policy.auth["idle_timeout_minutes"] * 60)
        await io.write(f"\n{self.host.name} - authorised access only\n\n")
        for _ in range(3):
            username = await io.readline("Username: ")
            password = await io.readline("Password: ", echo=False)
            if username is None or password is None:
                return
            local = self.local_login(username, password)
            if local:
                ok, reason, may_configure = True, "local account", True
            else:
                result = company.directory.authenticate(username, password, "telnet", self.host.name, src)
                if result.needs_code and result.reason == "one-time code required":
                    result = company.directory.authenticate(username, password, "telnet", self.host.name, src,
                                                            await io.readline("Verification code: ") or "-")
                ok, reason = result.ok, result.reason
                may_configure = ok and company.policy.authorize(result.user, "net.configure", self.host.name)
            log.syslog("device.log", "login", f"{'success' if ok else 'failure'} user={username!r} src={src} proto=telnet reason=\"{reason}\"")
            if ok:
                session = company.sessions.open(username.lower(), "telnet", self.host.name, src, writer.close)
                io.session = session
                try:
                    await DeviceCli(company, self.host, username, src, io, may_configure).interact()
                finally:
                    company.sessions.end(session)
                return
            await io.write("% Login failed\n")
