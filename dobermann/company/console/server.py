"""The operator console on 127.0.0.1: a map of the company, host controls, live
connections, accounts and copy-paste commands. For the person running the lab."""
from __future__ import annotations

import json
import time

from aiohttp import web

from ..core.settings import PACKAGE
from ..webapps.base import ENV


class Console:
    def __init__(self, company) -> None:
        self.company = company
        self.runner: web.AppRunner | None = None

    async def start(self) -> None:
        app = web.Application()
        app.router.add_get("/", self.index)
        app.router.add_get("/api/state", self.state)
        app.router.add_post("/api/host/{name}/{action}", self.host_action)
        app.router.add_get("/api/logs/{host}", self.logs)
        self.runner = web.AppRunner(app, access_log=None, handle_signals=False)
        await self.runner.setup()
        site = web.TCPSite(self.runner, "127.0.0.1", self.company.settings.console_port)
        await site.start()

    async def stop(self) -> None:
        if self.runner:
            await self.runner.cleanup()
            self.runner = None

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.company.settings.console_port}"

    async def index(self, request):
        return web.Response(text=ENV.get_template("console.html").render(company=self.company, domain=self.company.domain), content_type="text/html")

    async def state(self, request):
        c = self.company
        zones: dict[str, list] = {}
        for host in c.hosts.values():
            if host.name.startswith("ws-") and host.name not in (h for h in ()):
                pass
            zones.setdefault(host.zone, [])
        for host in c.hosts.values():
            down = host.name in c.fabric.down
            cut = host.name in c.fabric.isolated
            zones.setdefault(host.zone, []).append({
                "name": host.name, "ip": host.ip, "os": host.os, "role": host.role, "owner": host.owner,
                "up": host.running and not down, "cut": cut,
                "services": sorted({s.name for s in host.services.values() if s.running}),
                "ports": sorted(c.fabric.ports_of[host.name])})
        connections = [{"src": x.src, "src_name": c.fabric.name_of.get(x.src, c.fabric.zone(x.src)), "dst": x.dst, "port": x.port,
                        "age": int(time.time() - x.since)} for x in c.fabric.live_connections()[-80:]]
        findings = [f.as_dict() for f in c.audit()]
        counts = {"staff": sum(u.kind == "employee" for u in c.directory.users.values()), "hosts": len(c.hosts),
                  "sessions": len(c.sessions.items), **c.fabric.counters}
        return web.json_response({
            "name": c.name, "domain": c.domain, "zones": zones, "zone_labels": {k: v["label"] for k, v in c.inventory["zones"].items()},
            "connections": connections, "events": list(c.fabric.events)[-60:][::-1], "findings": findings, "counts": counts,
            "sessions": [{"user": s.user, "service": s.service, "host": s.host, "src": s.src, "age": int(time.time() - s.started)} for s in list(c.sessions.items.values())[-60:]]})

    async def host_action(self, request):
        host, action = request.match_info["name"], request.match_info["action"]
        if host not in self.company.hosts:
            raise web.HTTPNotFound()
        if action == "stop":
            await self.company.stop_host(host)
        elif action == "start":
            await self.company.start_host(host)
        elif action == "isolate":
            self.company.fabric.isolate(host, True)
        elif action == "restore":
            self.company.fabric.isolate(host, False)
        else:
            raise web.HTTPBadRequest()
        return web.json_response({"ok": True})

    async def logs(self, request):
        host = self.company.hosts.get(request.match_info["host"])
        if not host:
            raise web.HTTPNotFound()
        found = {}
        for path, entry in host.vfs.walk("/var/log") if host.vfs.is_dir("/var/log") else []:
            if not entry.is_dir and not entry.name[0].isdigit():
                found[path.removeprefix("/var/log/")] = host.vfs.read_text(path).splitlines()[-200:]
        win = "/C/inetpub/logs" if host.os == "windows" else None
        for path, entry in (host.vfs.walk("/C/Windows/System32/winevt/Logs") if host.os == "windows" and host.vfs.is_dir("/C/Windows/System32/winevt/Logs") else []):
            if not entry.is_dir:
                found[entry.name] = host.vfs.read_text(path).splitlines()[-200:]
        return web.json_response({"host": host.name, "logs": found})
