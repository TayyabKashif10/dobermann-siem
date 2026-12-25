"""Remote desktop. The opening exchange is genuine RDP (X.224 with a negotiation
request), so scanners recognise it. After that the session uses JSON lines, with
the operations a desktop needs: files, commands and shares."""
from __future__ import annotations

import asyncio
import base64
import json
import struct
import time

from ..core.clients import RDP_PROTOCOL
from ..core.fabric import NetError
from ..core.host import Service
from ..core.vfs import VfsError
from ..shell.base import ShellExit
from ..shell.windows import DOMAIN, WindowsShell


class RdpService(Service):
    name, program, run_as = "rdp", "TermService", "NETWORK SERVICE"

    async def open(self) -> None:
        self.servers = [await self.company.fabric.listen_stream(self.host.name, self.port, self.serve, limit=2 ** 25)]

    async def serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        src = writer.get_extra_info("peername")[0]
        header = await asyncio.wait_for(reader.readexactly(4), 30)
        size = struct.unpack(">H", header[2:])[0]
        if header[0] != 3 or not 11 <= size <= 1024:
            return
        body = await reader.readexactly(size - 4)
        if body[1] != 0xE0:
            return
        asked = struct.unpack("<I", body[-4:])[0] if len(body) >= 15 and body[-8] == 1 else 0
        if asked != RDP_PROTOCOL:                    # a real client: say that NLA is required, as a hardened host would
            reply = struct.pack("<BBHI", 3, 0, 8, 5)
        else:
            reply = struct.pack("<BBHI", 2, 0, 8, RDP_PROTOCOL)
        x224 = struct.pack(">BBHHB", 6 + len(reply), 0xD0, 0, 0x1234, 0) + reply
        writer.write(struct.pack(">BBH", 3, 0, len(x224) + 4) + x224)
        await writer.drain()
        if asked != RDP_PROTOCOL:
            return
        await self.desktop(reader, writer, src)

    def allowed(self, user) -> bool:
        return self.company.policy.authorize(user, "login.rdp", self.host.name)

    async def desktop(self, reader, writer, src: str) -> None:
        company, log = self.company, self.host.log
        say = lambda **answer: writer.write(json.dumps(answer).encode() + b"\n")
        shell = session = None
        try:
            while line := await reader.readline():
                try:
                    request = json.loads(line)
                    operation = str(request["op"])
                except (ValueError, KeyError, TypeError):
                    return
                if operation == "logon":
                    name, password = str(request.get("user", "")), str(request.get("password", ""))
                    result = company.directory.authenticate(name, password, "rdp", self.host.name, src, request.get("code") or None)
                    if not result.ok:
                        log.windows(4625, TargetUserName=name, TargetDomainName=DOMAIN, LogonType=10, IpAddress=src, FailureReason=result.reason)
                        if result.locked_now:
                            log.windows(4740, TargetUserName=name, TargetDomainName=DOMAIN)
                        say(error="one-time code required" if result.reason == "one-time code required" else
                            "To sign in remotely, you need the right to sign in through Remote Desktop Services." if result.reason == "not authorised"
                            else "Your password has expired and must be changed." if result.reason == "password expired"
                            else "The user name or password is incorrect.")
                    else:
                        user = result.user
                        log.windows(4624, TargetUserName=user.username, TargetDomainName=DOMAIN, LogonType=10, IpAddress=src)
                        session = company.sessions.open(user.username, "rdp", self.host.name, src, writer.close)
                        clean = password[:-6] if result.user.kind == "admin" and not request.get("code") else password
                        shell = WindowsShell(company, self.host, user.username, src, password=clean)
                        self.host.spawn(user.username, "explorer.exe")
                        say(ok=True, user=user.username, name=user.name, host=self.host.name, home=self.host.vfs.display(shell.home()), prompt=shell.prompt())
                elif shell is None:
                    say(error="log on first")
                elif operation == "logoff":
                    say(ok=True)
                    return
                else:
                    session.seen = time.time()
                    try:
                        say(**await self.act(shell, operation, request))
                    except (VfsError, NetError, ValueError) as problem:
                        say(error=str(problem) or "The operation failed.")
                    except ShellExit:
                        say(ok=True, closed=True)
                        return
                await writer.drain()
        finally:
            if shell:
                shell.close()
                log.windows(4634, TargetUserName=shell.user, LogonType=10, IpAddress=src)
                for pid, process in list(self.host.processes.items()):
                    if process.command == "explorer.exe" and process.user == shell.user:
                        del self.host.processes[pid]
                        break
            if session:
                session.close = None
                company.sessions.end(session)

    async def act(self, shell: WindowsShell, operation: str, request: dict) -> dict:
        path = str(request.get("path", ""))
        if operation in ("read", "write"):
            self.host.log.windows(4663, SubjectUserName=shell.user, ObjectName=path, AccessMask="ReadData" if operation == "read" else "WriteData")
        if operation == "list":
            return {"entries": await shell.list_folder(path)}
        if operation == "read":
            return {"data": base64.b64encode(await shell.read_file(path)).decode()}
        if operation == "write":
            await shell.write_file(path, base64.b64decode(request.get("data", "")))
            return {"ok": True}
        if operation == "run":
            shell.budget = 500
            result = await shell.execute(str(request.get("command", ""))[:4000])
            return {"out": result.out + result.err, "code": result.code, "prompt": shell.prompt()}
        raise ValueError("unsupported operation")
