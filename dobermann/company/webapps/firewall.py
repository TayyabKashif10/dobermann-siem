"""Firewall administration on fw01. Rule changes apply to the live network."""
from __future__ import annotations

from aiohttp import web

from ..shell.device import add_rule, remove_rule
from .base import WebService, back, signed_in


class FirewallAdminService(WebService):
    name, title, template, login_service = "fwadmin", "Firewall", "firewall.html", "fwadmin"
    program = "lighttpd"

    def routes(self, router) -> None:
        router.add_get("/", self.home)
        router.add_post("/rules", self.change)

    def nav(self, user):
        return [("/", "Rules")]

    @signed_in
    async def home(self, request):
        self.require(request, "net.read", "firewall")
        fabric = self.company.fabric
        return self.page(request, rules=fabric.rules, zones=fabric.zones, events=list(fabric.events)[-40:][::-1], note=request.query.get("note", ""),
                         may_change=self.can(request["user"], "net.configure", "firewall"))

    @signed_in
    async def change(self, request):
        self.require(request, "net.configure", "firewall")
        form, user = await request.post(), request["user"].username
        try:
            if form.get("remove"):
                remove_rule(self.company, int(form["remove"]))
                text = f"removed rule {form['remove']}"
            else:
                values = [str(form.get(k, "")).strip() for k in ("action", "src", "dst", "ports", "note")]
                add_rule(self.company, *values)
                text = "added " + " ".join(values)
        except (ValueError, KeyError) as problem:
            raise back(request, "/", f"Not changed: {problem}") from None
        self.host.log.syslog("device.log", "webadmin", f"user={user} src={request.remote} {text}")
        raise back(request, "/", "The rule set has been updated.")
