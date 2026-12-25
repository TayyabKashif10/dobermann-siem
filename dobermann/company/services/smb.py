"""File shares. SMB itself needs port 445, which belongs to Windows on this PC, so
this is a small JSON-lines protocol with the same steps: negotiate, log in, open
a share, then list, read, write or delete."""
from __future__ import annotations

import asyncio
import base64
import json
import time

from ..core.host import Service
from ..core.vfs import VfsError

ROOT = "/srv/shares"


class SmbService(Service):
    name, program = "smb", "/usr/sbin/smbd --foreground"

    async def open(self) -> None:
        self.servers = [await self.company.fabric.listen_stream(self.host.name, self.port, self.serve, limit=2 ** 25)]

    async def serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        src, company, log = writer.get_extra_info("peername")[0], self.company, self.host.log
        user = session = None
        writer_say = lambda **answer: writer.write(json.dumps(answer).encode() + b"\n")
        try:
            while line := await reader.readline():
                try:
                    request = json.loads(line)
                    operation = str(request["op"])
                except (ValueError, KeyError, TypeError):
                    writer_say(error="STATUS_INVALID_PARAMETER")
                    return
                if operation == "negotiate":
                    writer_say(dialect="DBM/1", server=self.host.name, domain=company.domain.split(".")[0].upper())
                elif operation == "session_setup":
                    result = company.directory.authenticate(str(request.get("user", "")), str(request.get("password", "")), "smb", self.host.name, src)
                    log.syslog("samba/audit.log", "smbd", f"session_setup|{request.get('user')}|{src}|{'ok' if result.ok else 'fail (' + result.reason + ')'}")
                    if result.ok:
                        user = result.user
                        session = company.sessions.open(user.username, "smb", self.host.name, src, writer.close)
                        writer_say(ok=True)
                    else:
                        writer_say(error="STATUS_LOGON_FAILURE" if result.reason != "password expired" else "STATUS_PASSWORD_EXPIRED")
                elif user is None:
                    writer_say(error="STATUS_ACCESS_DENIED")
                elif operation == "logoff":
                    writer_say(ok=True)
                    return
                else:
                    session.seen = time.time()
                    share, path = str(request.get("share", "")), str(request.get("path", ""))
                    try:
                        answer = self.act(user, operation, share, path, request)
                        outcome = "ok"
                    except (VfsError, ValueError) as problem:
                        outcome = str(problem) if str(problem).startswith("STATUS_") else "STATUS_OBJECT_NAME_NOT_FOUND"
                        answer = {"error": outcome}
                    log.syslog("samba/audit.log", "smbd", f"{user.username}|{src}|{operation}|{outcome}|{share}/{path}")
                    writer_say(**answer)
                await writer.drain()
        finally:
            if session:
                session.close = None
                company.sessions.end(session)

    def act(self, user, operation: str, share: str, path: str, request: dict) -> dict:
        vfs, policy = self.host.vfs, self.company.policy
        shares = policy.data["classification"]["shares"]
        if operation == "shares":
            return {"shares": [s for s in shares if policy.authorize(user, "share.read", s, quiet=True)]}
        if share not in shares:
            raise VfsError("STATUS_BAD_NETWORK_NAME")
        if not policy.authorize(user, "share.read" if operation in ("list", "read") else "share.write", share):
            raise VfsError("STATUS_ACCESS_DENIED")
        target = vfs.norm(path.replace("\\", "/"), f"{ROOT}/{share}")
        if not (target + "/").startswith(f"{ROOT}/{share}/"):
            raise VfsError("STATUS_ACCESS_DENIED")
        if operation == "list":
            return {"entries": [{"name": e.name, "dir": e.is_dir, "size": e.size, "mtime": e.mtime} for e in vfs.list(target)]}
        if operation == "read":
            return {"data": base64.b64encode(vfs.read(target)).decode()}
        if operation == "write":
            vfs.write(target, base64.b64decode(request.get("data", "")), owner=user.username)
            return {"ok": True}
        if operation == "delete" and target != f"{ROOT}/{share}":
            vfs.remove(target, recursive=bool(request.get("recursive")))
            return {"ok": True}
        raise VfsError("STATUS_NOT_SUPPORTED")
