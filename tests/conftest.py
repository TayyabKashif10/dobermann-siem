"""Every test file gets a company of its own, on its own address range and state
folder, running in a background thread. Files can therefore run side by side."""
from __future__ import annotations

import asyncio
import re
import socket
import ssl
import threading
from pathlib import Path

import pytest

from dobermann.company.core import clients
from dobermann.company.core.eventloop import CompanyLoop, quiet_disconnects
from dobermann.company.core.settings import PROJECT, Settings
from dobermann.company.runtime import Company, wipe_state

FILES = sorted(p.name for p in Path(__file__).parent.glob("test_*.py"))


class Running:
    def __init__(self, number: int, name: str, activity: bool = False) -> None:
        self.state = PROJECT / "var-test" / name
        wipe_state(self.state)
        self.settings = Settings(prefix=f"127.{30 + number}", internet=f"127.{130 + number}", state=self.state, console_port=18900 + number, activity=activity)
        self.loop = CompanyLoop()
        self.loop.unexpected_errors = []
        self.loop.set_exception_handler(quiet_disconnects)
        self.thread = threading.Thread(target=self.loop.run_forever, daemon=True)
        self.thread.start()

        async def build() -> Company:
            company = Company(self.settings)
            await company.start()
            return company
        self.company: Company = self.run(build(), 60)

    def run(self, coroutine, timeout: float = 30):
        return asyncio.run_coroutine_threadsafe(coroutine, self.loop).result(timeout)

    def close(self) -> None:
        self.run(self.company.stop())
        self.loop.call_soon_threadsafe(self.loop.stop)
        self.thread.join(5)
        self.loop.close()
        wipe_state(self.state)

    # -- helpers for tests ---------------------------------------------------------
    def ip(self, name: str) -> str:
        return self.company.hosts[name].ip

    def outside(self, n: int = 6) -> str:
        return f"{self.settings.internet}.66.{n}"

    def password(self, user: str) -> str:
        return self.company.credentials[user]["password"]

    def code(self, user: str) -> str:
        return self.company.policy.totp(self.company.directory.users[user].totp_secret)

    def user(self, *, dept: str = "", role: str = "", kind: str = "employee", index: int = 0):
        """The n-th ordinary user that fits; planted oddities are left out."""
        def fits(u) -> bool:
            planted = u.never_expires or u.status == "left" or (kind == "employee" and len(u.roles & {"sales", "finance"}) > 1)
            return u.kind == kind and not planted and (not dept or u.dept == dept) and (not role or role in u.roles) and (bool(role) or "manager" not in u.roles)
        return [u for u in self.company.directory.users.values() if fits(u)][index]

    def log(self, host: str, file: str) -> str:
        return self.company.hosts[host].vfs.read_text(f"/var/log/{file}")

    def http(self, src: str, method: str, url: str, headers: dict | None = None, body: bytes = b""):
        return self.run(clients.http(self.company.fabric, src, method, url, headers, body))

    def form(self, src: str, url: str, fields: dict, cookie: str = ""):
        from urllib.parse import urlencode
        headers = {"Content-Type": "application/x-www-form-urlencoded", **({"Cookie": cookie} if cookie else {})}
        return self.http(src, "POST", url, headers, urlencode(fields).encode())

    def web_login(self, src: str, host: str, user: str, code: str = "") -> str:
        """Log in to a web application and return the cookie header."""
        reply = self.form(src, f"https://{host}/login", {"username": user, "password": self.password(user), "code": code})
        assert reply.status == 302, re.sub(r"<[^>]+>", " ", reply.text)[-400:]
        return "session=" + reply.cookies()["session"]

    def tcp(self, src: str, host: str, port: int, timeout: float = 5) -> socket.socket:
        return socket.create_connection((self.ip(host), port), timeout=timeout, source_address=(src, 0))

    def tls(self) -> ssl.SSLContext:
        return ssl.create_default_context(cafile=str(self.state / "tls" / "ca.crt"))

    def reachable(self, src: str, host: str, port: int) -> bool:
        """True if the firewall lets this source in. A refusal closes the connection at once."""
        try:
            with self.tcp(src, host, port, 3) as sock:
                sock.settimeout(0.35)
                try:
                    return sock.recv(1) != b""
                except TimeoutError:
                    return True
        except OSError:
            return False


@pytest.fixture(scope="module")
def co(request):
    name = Path(request.module.__file__).name
    running = Running(FILES.index(name), name.removesuffix(".py"), activity=getattr(request.module, "ACTIVITY", False))
    yield running
    unexpected = list(running.loop.unexpected_errors)
    running.close()
    assert not unexpected, unexpected
