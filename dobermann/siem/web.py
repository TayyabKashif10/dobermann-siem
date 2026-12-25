"""The analyst's page on 127.0.0.1: what needs attention, the story behind it, and the
log lines that prove it. Text from logs is written by attackers, so the page only ever
inserts it as text, and only requests from this page itself may change anything."""
from __future__ import annotations

import asyncio
import time
from pathlib import Path

from aiohttp import web

from ..collector.store import Store
from ..company.core.settings import ASSETS
from .cases import STAGE
from .incidents import PRIORITIES, STATUSES, Incidents, clock
from .knowledge import Knowledge
from .views import ACTIVE, CATEGORIES, RANGES, Views

HEADERS = {"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
           "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; font-src 'self'; img-src data:; frame-ancestors 'none'"}
SCRIPTS = ("page.js", "tools.js", "overview.js", "incidents.js", "report.js", "logs.js")
FILES = {"/": ("page.html", "text/html"), "/page.css": ("page.css", "text/css"), **{f"/{name}": (name, "text/javascript") for name in SCRIPTS}}
FONTS = ("sans.woff2", "mono.woff2")
BRIEF = ("id", "status", "priority", "risk", "category", "title", "who", "first_seen", "last_seen", "tactics", "hosts", "users")


class Page:
    def __init__(self, data: Path, port: int = 8901, state: Path | None = None) -> None:
        self.data, self.port, self.state, self.runner = Path(data), port, state and Path(state), None
        self._incidents: Incidents | None = None
        self._store: Store | None = None
        self._views: Views | None = None
        self._know: tuple[int, Knowledge | None] = (0, None)

    @property
    def incidents(self) -> Incidents:
        self._incidents = self._incidents or Incidents(self.data / "siem.db")
        return self._incidents

    @property
    def store(self) -> Store | None:
        if self._store is None and (self.data / "events.db").exists():
            self._store = Store(self.data / "events.db", read_only=True)
        return self._store

    @property
    def views(self) -> Views:
        self._views = self._views or Views(self.incidents)
        return self._views

    @property
    def know(self) -> Knowledge | None:
        """Names, roles and importance of machines. Without them the page shows less, but works."""
        try:
            changed = (self.state / "hosts.json").stat().st_mtime_ns if self.state else 0
            if changed != self._know[0]:
                self._know = (changed, Knowledge.load(self.state))
        except (OSError, ValueError, KeyError):                 # not started yet, or being rebuilt
            pass
        return self._know[1]

    async def start(self) -> None:
        app = web.Application(client_max_size=8192, middlewares=[self._guard])
        for path in FILES:
            app.router.add_get(path, self.file)
        for name in FONTS:
            app.router.add_get(f"/{name}", self.font)
        app.router.add_get("/api/overview", self.overview)
        app.router.add_get("/api/events", self.events)
        app.router.add_get("/api/activity", self.activity)
        app.router.add_get("/api/incidents/{id:\\d+}", self.incident)
        app.router.add_post("/api/incidents/{id:\\d+}", self.change)
        app.router.add_post("/api/incidents/{id:\\d+}/restore", self.restore)
        app.router.add_post("/api/clear", self.clear)
        self.runner = web.AppRunner(app, access_log=None, handle_signals=False)
        await self.runner.setup()
        await web.TCPSite(self.runner, "127.0.0.1", self.port).start()

    async def stop(self) -> None:
        if self.runner:
            await self.runner.cleanup()
        for held in (self._incidents, self._store):
            if held:
                held.close()

    @web.middleware
    async def _guard(self, request, handler):
        """A page elsewhere must not be able to read incidents or close them."""
        own = (f"127.0.0.1:{self.port}", f"localhost:{self.port}")
        if request.host not in own or request.headers.get("Origin", f"http://{request.host}") != f"http://{request.host}":
            return web.json_response({"error": "only this page may ask"}, status=403, headers=HEADERS)
        try:
            response = await handler(request)
        except web.HTTPException as problem:
            return web.json_response({"error": problem.reason}, status=problem.status, headers=HEADERS)
        response.headers.update(HEADERS)
        return response

    async def file(self, request):
        name, kind = FILES[request.path]
        return web.Response(text=(Path(__file__).parent / "page" / name).read_text("utf-8"), content_type=kind)

    async def font(self, request):
        return web.Response(body=(ASSETS / request.path.lstrip("/")).read_bytes(), content_type="font/woff2")

    async def overview(self, request):
        found, store = self.incidents.list(limit=300), self.store
        active = [i for i in found if i["status"] in ACTIVE]
        counts = dict(self.incidents.db.execute("SELECT priority, count(*) FROM incidents WHERE status IN ('open', 'investigating') AND merged_into IS NULL GROUP BY priority").fetchall())
        newest = store.db.execute("SELECT id, collected_at FROM events ORDER BY id DESC LIMIT 1").fetchone() if store else None
        oldest = store.db.execute("SELECT min(id) FROM events").fetchone()[0] if newest else None
        done, stored = int(self.incidents.meta("cursor") or 0), newest["id"] if newest else 0
        cut = {}
        for r in self.incidents.responses():
            if r["state"] == "cut":
                cut.setdefault(r["incident"], []).append(r["target"].partition(":")[2])
        return web.json_response({
            "incidents": [{k: i[k] for k in BRIEF} | {"cut_off": cut.get(i["id"], []), "signals": len(i["story"]), "events": len(i["events"])} for i in found],
            "counts": {str(p): counts.get(p, 0) for p in PRIORITIES}, "active": sum(counts.values()),
            "events": {"stored": stored - oldest + 1 if oldest else 0, "waiting": max(stored - done, 0), "last": newest["collected_at"] if newest else None},
            "last_run": self.incidents.meta("last_run"), "now": clock(time.time()),
            "affected": self.views.exposed(active, self.know), "alerts": self.incidents.alerts(limit=12)})

    async def events(self, request):
        asked = request.query
        try:
            numbers = {k: int(asked[k]) for k in ("after", "before", "shown") if asked.get(k)}
        except ValueError:
            raise web.HTTPBadRequest() from None
        if any(not 0 <= n < 2 ** 62 for n in numbers.values()) or asked.get("category", "") not in ("", *CATEGORIES):
            raise web.HTTPBadRequest()
        return web.json_response(self.views.log(self.store, **numbers, **{k: asked.get(k, "").strip()[:200] for k in ("text", "place", "user", "type", "outcome", "category")}))

    async def activity(self, request):
        span = request.query.get("range", "1h")
        if span not in RANGES:
            raise web.HTTPBadRequest()
        return web.json_response(self.views.chart(self.store, span))

    async def incident(self, request):
        found = self.incidents.get(int(request.match_info["id"]))
        if not found:
            raise web.HTTPNotFound()
        # Older incidents lack two fields. Many logs only know the second, so ties go in the usual order of an attack.
        found["story"] = sorted(({"success": True, "value": 0.0, **step} for step in found["story"]), key=lambda s: (s["time"][:19], s["tactic"] != "initial-access", STAGE[s["tactic"]] or 7, not s["success"], s["time"]))
        wanted = list(dict.fromkeys([e for step in found["story"] for e in step["events"]] + found["events"][-400:]))[:1500]
        rows = self.store.db.execute(f"SELECT id, timestamp, host, source, event_type, outcome, user, src_ip, src_host, raw FROM events WHERE id IN ({','.join('?' * len(wanted))}) ORDER BY timestamp, id", wanted) if self.store else []
        return web.json_response({**found, "evidence": [dict(r) for r in rows], "affected": self.views.affected(found, self.know), "why": self.views.severity(found, self.know),
                                  "history": self.incidents.history(found["id"]), "responses": self.incidents.responses(found["id"]), "now": clock(time.time())})

    async def restore(self, request):
        if request.content_type != "application/json":
            raise web.HTTPUnsupportedMediaType()
        self.incidents.restore(int(request.match_info["id"]))
        return web.json_response({"ok": True})

    async def clear(self, request):
        """The engine does it, because it also has to forget what it holds in memory."""
        if request.content_type != "application/json":
            raise web.HTTPUnsupportedMediaType()
        self.incidents.meta("clear", "wanted")
        for _ in range(200):
            await asyncio.sleep(.1)
            if not self.incidents.meta("clear"):
                return web.json_response({"ok": True})
        self.incidents.meta("clear", "")                        # better not at all than at some surprising moment later
        raise web.HTTPServiceUnavailable()

    async def change(self, request):
        if request.content_type != "application/json":
            raise web.HTTPUnsupportedMediaType()
        try:
            wanted = await request.json()
            status, note = wanted["status"], str(wanted.get("note", ""))[:500]
        except (ValueError, KeyError, TypeError):
            raise web.HTTPBadRequest() from None
        if status not in STATUSES:
            raise web.HTTPBadRequest()
        if not self.incidents.set_status(int(request.match_info["id"]), status, note):
            raise web.HTTPNotFound()
        return web.json_response({"ok": True})
