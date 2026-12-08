"""The attack dashboard on 127.0.0.1: start an attack on the company and follow it step by
step. The SIEM reports here too, when it wants somebody cut off."""
from __future__ import annotations

import json
import time

from aiohttp import web

from ..attacks import Attacks, Busy
from ..core.settings import ASSETS
from ..webapps.base import ENV

FRESH = {"Cache-Control": "no-store"}


class Console:
    def __init__(self, company) -> None:
        self.company = company
        self.attacks = Attacks(company)
        self.runner: web.AppRunner | None = None

    async def start(self) -> None:
        app = web.Application(client_max_size=65536, middlewares=[self._guard])
        app.router.add_get("/", self.index)
        for name in ("sans.woff2", "mono.woff2"):
            app.router.add_get(f"/{name}", self.font)
        app.router.add_get("/api/attacks", self.report)
        app.router.add_post("/api/attacks/start", self.launch)
        app.router.add_post("/api/attacks/stop", self.halt)
        app.router.add_post("/api/restore", self.restore)
        app.router.add_post("/api/siem", self.siem)
        self.runner = web.AppRunner(app, access_log=None, handle_signals=False)
        await self.runner.setup()
        await web.TCPSite(self.runner, "127.0.0.1", self.company.settings.console_port).start()

    async def stop(self) -> None:
        await self.attacks.stop()
        if self.runner:
            await self.runner.cleanup()
            self.runner = None

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.company.settings.console_port}"

    @web.middleware
    async def _guard(self, request, handler):
        """A page elsewhere must not be able to start attacks or cut people off."""
        port = self.company.settings.console_port
        if request.host not in (f"127.0.0.1:{port}", f"localhost:{port}") or request.headers.get("Origin", f"http://{request.host}") != f"http://{request.host}":
            raise web.HTTPForbidden()
        if request.method == "POST":
            if request.content_type != "application/json":
                raise web.HTTPUnsupportedMediaType()
            try:
                request["body"] = await request.json()
            except (json.JSONDecodeError, UnicodeError):
                raise web.HTTPBadRequest() from None
            if not isinstance(request["body"], dict):
                raise web.HTTPBadRequest()
        return await handler(request)

    async def index(self, request):
        return web.Response(text=ENV.get_template("attacks.html").render(company=self.company), content_type="text/html", headers=FRESH)

    async def font(self, request):
        return web.Response(body=(ASSETS / request.path.lstrip("/")).read_bytes(), content_type="font/woff2", headers=FRESH)

    async def report(self, request):
        return web.json_response(self.attacks.report(), headers=FRESH)

    async def launch(self, request):
        try:
            raid = self.attacks.start(str(request["body"].get("attack", "")))
        except ValueError as problem:
            return web.json_response({"error": str(problem)}, status=400)
        except Busy:
            return web.json_response({"error": "An attack is running already."}, status=409)
        return web.json_response(raid.report())

    async def halt(self, request):
        await self.attacks.stop()
        return web.json_response({"ok": True})

    async def restore(self, request):
        return web.json_response({"restored": self.company.containment.restore()})

    async def siem(self, request):
        """The SIEM says it is there, and what it wants done. The answer is who is cut off now."""
        body, held = request["body"], self.company.containment
        self.attacks.siem_seen, self.attacks.siem_port = time.time(), int(body.get("port") or 0)
        for order in body.get("orders", []):
            keys = [str(k) for k in order.get("keys", [])]
            if order.get("do") == "restore":
                held.restore(keys)
            else:
                if order.get("do") == "cut":
                    held.cut(keys, order.get("incident"))
                self.attacks.heard({k: order.get(k) for k in ("incident", "priority", "title")}, keys)
        return web.json_response({"cut_off": list(held.held)})
