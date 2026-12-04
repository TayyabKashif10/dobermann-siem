"""Simulated staff: they log in and use the real interfaces from their own
workstations, so the company is never silent. This is ordinary background
traffic, the kind a SIEM must tell apart from an intruder. On by default."""
from __future__ import annotations

import asyncio
import random

from .core import clients
from .core.fabric import NetError


class Activity:
    def __init__(self, company) -> None:
        self.company = company
        self.rng = random.Random(company.inventory["company"]["seed"] ^ 0x5151)
        self.task: asyncio.Task | None = None
        self.done = 0
        self.staff = [u for u in company.directory.users.values() if u.kind == "employee" and u.active() and u.workstation]

    def start(self) -> None:
        self.task = asyncio.create_task(self._run())

    async def stop(self) -> None:
        if self.task:
            self.task.cancel()
            try:
                await self.task
            except asyncio.CancelledError:
                pass
            await asyncio.sleep(0.1)                    # let in-flight actions unwind

    async def _run(self) -> None:
        await asyncio.sleep(1.0)
        running: set[asyncio.Task] = set()
        while True:
            await asyncio.sleep(max(0.02, self.rng.expovariate(self.company.settings.activity_rate)))
            if len(running) >= 10:                     # a cap, so the lab stays light
                _, running = await asyncio.wait(running, return_when=asyncio.FIRST_COMPLETED)
            user = self.rng.choice(self.staff)
            if not user.active() or self.company.hosts[user.workstation].ip in self.company.fabric.blocked:
                continue                               # cut off: they are on the phone to the helpdesk
            task = asyncio.create_task(self._one(user))
            running.add(task)
            task.add_done_callback(running.discard)

    async def _one(self, user) -> None:
        try:
            await asyncio.wait_for(self._act(user), 20)
            self.done += 1
        except (NetError, clients.PgError, clients.NetError, asyncio.TimeoutError, OSError, KeyError, IndexError, ValueError):
            pass                                       # a failed action is itself realistic

    async def _act(self, user) -> None:
        net, src = self.company.fabric, self.company.hosts[user.workstation].ip
        password = self.company.credentials.get(user.username, {}).get("password", "")
        if not password:
            return
        choices = ["dns", "web", "mail", "intranet", "share"]
        if user.dept in ("operations", "warehouse", "sales", "finance"):
            choices += ["erp", "erp"]
        if user.dept in ("sales", "operations", "support"):
            choices += ["db"]
        kind = self.rng.choice(choices)

        if kind == "dns":
            await clients.dns_lookup(net, src, f"{self.rng.choice(['intranet', 'erp', 'www', 'files01'])}.{self.company.domain}")
        elif kind == "web":
            await clients.http(net, src, "GET", "http://web01" + self.rng.choice(["/", "/services", "/track?ref=BF-100037"]))
        elif kind == "share":
            link = await clients.smb_connect(net, src, "files01", user.username, password)
            try:
                await link.ask(op="list", share=self.rng.choice(["public", "projects", user.dept]), path="")
            finally:
                link.close()
        elif kind == "db" and user.dept in ("sales", "operations", "support"):
            await clients.pg_query(net, src, "db01", "svc_report", self.company.credentials["svc_report"]["password"], "customers",
                                   "SELECT ref, status FROM shipments ORDER BY id DESC LIMIT 5", "report")
        else:                                          # a logged-in web session
            host = {"mail": "mail01", "intranet": "intra01", "erp": "erp01"}[kind]
            service = {"mail": "webmail", "intranet": "intranet", "erp": "erp"}[kind]
            reply = await self._login(net, src, host, service, user, password)
            if reply:
                pages = {"webmail": ["/", "/compose"], "intranet": ["/", "/people", "/policies", "/me"], "erp": ["/", "/m/orders", "/diagnostics"]}[service]
                await clients.http(net, src, "GET", f"https://{host}{self.rng.choice(pages)}", {"Cookie": reply})

    async def _login(self, net, src, host, service, user, password) -> str:
        from urllib.parse import urlencode
        code = self.company.policy.totp(user.totp_secret) if self.company.policy.mfa_required(user, service) else ""
        body = urlencode({"username": user.username, "password": password, "code": code}).encode()
        reply = await clients.http(net, src, "POST", f"https://{host}/login", {"Content-Type": "application/x-www-form-urlencoded"}, body)
        return "session=" + reply.cookies()["session"] if reply.status == 302 and "session" in reply.cookies() else ""
