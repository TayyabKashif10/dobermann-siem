"""Mail server. Accepts mail for company addresses only and stores it on mail01."""
from __future__ import annotations

import asyncio
import json
import time
from email import message_from_bytes, policy

from aiosmtpd.smtp import SMTP, AuthResult, LoginPassword

from ..core.host import Service

BOXES = "/var/mail"


class SmtpService(Service):
    name, program, run_as = "smtp", "/usr/lib/postfix/sbin/master -w", "postfix"

    async def open(self) -> None:
        loop, aliases = asyncio.get_running_loop(), self.company.inventory["mail_aliases"]
        self.aliases = aliases
        self.sequence = int(time.time() * 1000)
        self.servers = [await self.company.fabric.listen(
            self.host.name, self.port,
            lambda: SMTP(self, hostname=f"{self.host.name}.{self.company.domain}", ident="ESMTP Postfix", loop=loop,
                         authenticator=self.authenticate, auth_require_tls=False, data_size_limit=5_000_000))]

    def log(self, text: str) -> None:
        self.host.log.syslog("mail.log", "postfix/smtpd", text)

    def authenticate(self, server, session, envelope, mechanism, data) -> AuthResult:
        if not isinstance(data, LoginPassword):
            return AuthResult(success=False, handled=False)
        name = data.login.decode("utf-8", "replace")
        result = self.company.directory.authenticate(name, data.password.decode("utf-8", "replace"), "smtp", self.host.name, session.peer[0])
        self.log(f"client={session.peer[0]} sasl_username={name} auth={'ok' if result.ok else 'failed'}")
        return AuthResult(success=result.ok, handled=False, auth_data=name)

    async def handle_RCPT(self, server, session, envelope, address, options):
        name, _, domain = address.lower().partition("@")
        if domain != self.company.domain:
            self.log(f"NOQUEUE: reject: RCPT from {session.peer[0]}: 554 Relay access denied; from=<{envelope.mail_from}> to=<{address}>")
            return "554 5.7.1 Relay access denied"
        if name not in self.aliases and not self.company.directory.get(name):
            self.log(f"NOQUEUE: reject: RCPT from {session.peer[0]}: 550 User unknown; from=<{envelope.mail_from}> to=<{address}>")
            return "550 5.1.1 User unknown"
        envelope.rcpt_tos.append(address)
        return "250 OK"

    async def handle_DATA(self, server, session, envelope):
        self.sequence += 1
        header = f"Received: from {session.host_name or 'unknown'} ([{session.peer[0]}]) by {self.host.name}; {time.strftime('%a, %d %b %Y %H:%M:%S %z')}\r\n"
        names = set()
        for address in envelope.rcpt_tos:
            name = address.lower().partition("@")[0]
            if name in self.aliases:
                names |= {u.username for u in self.company.directory.users.values() if u.dept == self.aliases[name] and u.kind == "employee" and u.active()}
            else:
                names.add(self.company.directory.get(name).username)
        for name in names:
            self.host.vfs.write(f"{BOXES}/{name}/{self.sequence}.eml", header.encode() + envelope.content, save=False)
        self.log(f"{self.sequence:X}: client={session.peer[0]} from=<{envelope.mail_from}> to=<{','.join(envelope.rcpt_tos)}> size={len(envelope.content)} status=delivered")
        return f"250 2.0.0 Ok: queued as {self.sequence:X}"

    # -- mailbox access for webmail -----------------------------------------------------------
    def messages(self, username: str, limit: int = 50) -> list[dict]:
        folder = f"{BOXES}/{username}"
        if not self.host.vfs.is_dir(folder):
            return []
        entries = sorted((e for e in self.host.vfs.list(folder) if e.name.endswith(".eml")), key=lambda e: e.name, reverse=True)[:limit]
        read = self._read(username)
        found = []
        for entry in entries:
            message = message_from_bytes(self.host.vfs.read(f"{folder}/{entry.name}"), policy=policy.default)
            number = entry.name.removesuffix(".eml")
            found.append({"id": number, "from": str(message["From"] or ""), "subject": str(message["Subject"] or "(no subject)"), "time": entry.mtime, "read": number in read})
        return found

    def _read(self, username: str) -> set[str]:
        path = f"{BOXES}/{username}/read.json"
        return set(json.loads(self.host.vfs.read_text(path))) if self.host.vfs.exists(path) else set()

    def message(self, username: str, number: str) -> dict | None:
        path = f"{BOXES}/{username}/{number}.eml"
        if not number.isdigit() or not self.host.vfs.exists(path):
            return None
        self.host.vfs.write(f"{BOXES}/{username}/read.json", json.dumps(sorted(self._read(username) | {number})), save=False)
        message = message_from_bytes(self.host.vfs.read(path), policy=policy.default)
        body = message.get_body(("plain", "html"))
        return {"id": number, "from": str(message["From"] or ""), "to": str(message["To"] or ""), "subject": str(message["Subject"] or "(no subject)"),
                "received": str(message["Received"] or ""), "body": body.get_content() if body else ""}
