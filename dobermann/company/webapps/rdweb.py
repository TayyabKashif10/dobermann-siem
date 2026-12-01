"""Remote desktop gateway on rdgw01: a desktop in the browser. Each session is a
real connection from rdgw01 to the workstation's port 3389."""
from __future__ import annotations

import json

from aiohttp import WSMsgType, web

from ..core import clients
from .base import WebService, signed_in


class RdWebService(WebService):
    name, title, template, login_service = "rdweb", "Remote desktop", "rdweb.html", "rdweb"
    program, run_as = "w3wp.exe", "SYSTEM"

    def routes(self, router) -> None:
        router.add_get("/", self.home)
        router.add_get("/desktop/{host}", self.desktop)
        router.add_get("/ws/{host}", self.channel)

    def log(self, message: str) -> None:
        self.host.log.raw("rdweb.log", message)

    async def on_login(self, session, user, password) -> None:
        clean = password[:-6] if user.kind == "admin" and password[-6:].isdigit() else password
        session.data["password"] = clean

    @signed_in
    async def home(self, request):
        user = request["user"]
        hosts = [h for h in self.company.hosts.values() if h.os == "windows" and "rdp" in h.services and self.can(user, "login.rdp", h.name)]
        return self.page(request, view="home", hosts=hosts)

    @signed_in
    async def desktop(self, request):
        host = self.company.hosts.get(request.match_info["host"])
        if host is None or "rdp" not in host.services:
            raise web.HTTPNotFound(reason="There is no such computer.")
        self.require(request, "login.rdp", host.name)
        return self.page(request, "desktop.html", target=host, needs_code=self.company.policy.mfa_required(request["user"], "rdp"))

    async def channel(self, request):
        user, session = request["user"], request.get("session")
        if user is None:
            raise web.HTTPUnauthorized(reason="Log in first.")
        socket = web.WebSocketResponse(max_msg_size=2 ** 25, heartbeat=30)
        await socket.prepare(request)
        link = None
        try:
            link = await clients.rdp_connect(self.company.fabric, self.host.ip, request.match_info["host"], user.username, session.data["password"], request.query.get("code") or None)
            await socket.send_json({"id": 0, "ok": True, "home": self.company.hosts[request.match_info["host"]].vfs.display(f"/C/Users/{user.username}")})
            async for message in socket:
                if message.type != WSMsgType.TEXT:
                    break
                if self.company.sessions.get(session.id, "rdweb") is None:
                    break
                call = json.loads(message.data)
                number = call.pop("id", None)
                if call.get("op") not in ("list", "read", "write", "run"):
                    continue
                try:
                    answer = await link.ask(**call)
                except clients.NetError as problem:
                    answer = {"error": str(problem)}
                    if link.reader.at_eof():
                        await socket.send_json({"id": number, **answer, "closed": True})
                        break
                await socket.send_json({"id": number, **answer})
        except clients.NetError as problem:
            await socket.send_json({"id": 0, "error": str(problem)})
        except (ValueError, ConnectionError):
            pass
        finally:
            if link:
                link.close()
            await socket.close()
        return socket
