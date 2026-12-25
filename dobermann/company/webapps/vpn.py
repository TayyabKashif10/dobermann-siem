"""VPN login page on vpn01. A login yields a pool address and a tunnel key."""
from __future__ import annotations

from aiohttp import web

from .base import WebService, signed_in


class VpnPortalService(WebService):
    name, title, template, login_service = "vpnportal", "Remote access", "vpn.html", "vpn"

    def routes(self, router) -> None:
        router.add_get("/", self.home)

    async def on_login(self, session, user, password) -> None:
        base = str(self.company.fabric.zones["vpn"].network_address).rsplit(".", 1)[0]
        used = {s.data.get("pool_ip") for s in self.company.sessions.items.values() if s.service == "vpn"}
        address = next((f"{base}.{n}" for n in range(10, 250) if f"{base}.{n}" not in used), None)
        if address is None:
            self.company.sessions.end(session)
            raise web.HTTPServiceUnavailable(reason="All VPN addresses are in use.")
        session.data["pool_ip"] = address
        self.host.log.syslog("vpn.log", "vpnd", f"session started user={user.username} src={session.src} pool_ip={address}")

        def finish() -> None:
            for link in list(session.data.get("links", ())):
                link.close()
            self.host.log.syslog("vpn.log", "vpnd", f"session ended user={user.username} pool_ip={address}")
        session.close = finish

    @signed_in
    async def home(self, request):
        session = request["session"]
        tunnel = {"server": f"{self.host.ip}:{self.host.services['socks'].port}", "user": session.user, "key": session.id, "pool_ip": session.data["pool_ip"]}
        if "application/json" in request.headers.get("Accept", ""):
            return web.json_response(tunnel)
        return self.page(request, tunnel=tunnel)
