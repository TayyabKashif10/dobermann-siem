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
        """Configure the local dashboard and defer database access until needed."""
        self.data, self.port, self.state, self.runner = Path(data), port, state and Path(state), None
        self._incidents: Incidents | None = None
        self._store: Store | None = None
        self._views: Views | None = None
        self._know: tuple[int, Knowledge | None] = (0, None)

    @property
    def incidents(self) -> Incidents:
        """Open and cache the dashboard's incident database connection."""
        self._incidents = self._incidents or Incidents(self.data / "siem.db")
        return self._incidents

    @property
    def store(self) -> Store | None:
        """Open the event store read-only once the collector has created it."""
        if self._store is None and (self.data / "events.db").exists():
            self._store = Store(self.data / "events.db", read_only=True)
        return self._store

    @property
    def views(self) -> Views:
        """Get the cached view builder for this dashboard."""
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
        """Register the dashboard's assets and API routes, then start the local listener."""
        app = web.Application(client_max_size=8192, middlewares=[self._guard])
        # Register only bundled assets before adding the JSON endpoints.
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
        """Shut down the listener and close any open database connections."""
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
        """Serve a dashboard asset from the registered file list."""
        name, kind = FILES[request.path]
        return web.Response(text=(Path(__file__).parent / "page" / name).read_text("utf-8"), content_type=kind)

    async def font(self, request):
        """Serve a bundled dashboard font."""
        return web.Response(body=(ASSETS / request.path.lstrip("/")).read_bytes(), content_type="font/woff2")

    async def overview(self, request):
        """Return the dashboard summary of incidents, recent activity, and response status."""
        found = self.incidents.list(limit=300)
        active = [incident for incident in found if incident["status"] in ACTIVE]
        counts = dict(self.incidents.db.execute(
            "SELECT priority, count(*) FROM incidents "
            "WHERE status IN ('open', 'investigating') AND merged_into IS NULL GROUP BY priority"
        ).fetchall())

        # Group confirmed response actions by incident for the dashboard list.
        cut = {}
        for response in self.incidents.responses():
            if response["state"] == "cut":
                target = response["target"].partition(":")[2]
                cut.setdefault(response["incident"], []).append(target)
        summaries = []
        for incident in found:
            summary = {key: incident[key] for key in BRIEF}
            summary.update(cut_off=cut.get(incident["id"], []), signals=len(incident["story"]), events=len(incident["events"]))
            summaries.append(summary)

        return web.json_response({
            "incidents": summaries,
            "counts": {str(priority): counts.get(priority, 0) for priority in PRIORITIES},
            "active": sum(counts.values()),
            "events": self._collection_status(),
            "last_run": self.incidents.meta("last_run"),
            "now": clock(time.time()),
            "affected": self.views.exposed(active, self.know),
            "alerts": self.incidents.alerts(limit=12),
        })

    def _collection_status(self) -> dict:
        """Summarize retention and the backlog between collection and detection."""
        store = self.store
        newest = store.db.execute("SELECT id, collected_at FROM events ORDER BY id DESC LIMIT 1").fetchone() if store else None
        if newest is None:
            return {"stored": 0, "waiting": 0, "last": None}
        oldest = store.db.execute("SELECT min(id) FROM events").fetchone()[0]
        done = int(self.incidents.meta("cursor") or 0)
        return {
            "stored": newest["id"] - oldest + 1 if oldest else 0,
            "waiting": max(newest["id"] - done, 0),
            "last": newest["collected_at"],
        }

    async def events(self, request):
        """Validate event filters and return a page of live log events."""
        asked = request.query
        # Validate numeric paging bounds separately from text filters.
        try:
            numbers = {k: int(asked[k]) for k in ("after", "before", "shown") if asked.get(k)}
        except ValueError:
            raise web.HTTPBadRequest() from None
        if any(not 0 <= n < 2 ** 62 for n in numbers.values()) or asked.get("category", "") not in ("", *CATEGORIES):
            raise web.HTTPBadRequest()
        fields = ("text", "place", "user", "type", "outcome", "category")
        filters = {key: asked.get(key, "").strip()[:200] for key in fields}
        return web.json_response(self.views.log(self.store, **numbers, **filters))

    async def activity(self, request):
        """Return chart data for a supported time range."""
        span = request.query.get("range", "1h")
        if span not in RANGES:
            raise web.HTTPBadRequest()
        return web.json_response(self.views.chart(self.store, span))

    async def incident(self, request):
        """Return an incident with its ordered story, supporting logs, and response history."""
        found = self.incidents.get(int(request.match_info["id"]))
        if not found:
            raise web.HTTPNotFound()
        # Supply defaults for older incidents and use stage order within each second.
        steps = ({"success": True, "value": 0.0, **step} for step in found["story"])
        found["story"] = sorted(steps, key=lambda step: (
            step["time"][:19], step["tactic"] != "initial-access", STAGE[step["tactic"]] or 7,
            not step["success"], step["time"],
        ))
        return web.json_response({
            **found,
            "evidence": self._evidence(found),
            "affected": self.views.affected(found, self.know),
            "why": self.views.severity(found, self.know),
            "history": self.incidents.history(found["id"]),
            "responses": self.incidents.responses(found["id"]),
            "now": clock(time.time()),
        })

    def _evidence(self, incident: dict) -> list[dict]:
        """Load surviving evidence, prioritizing event IDs linked from the story."""
        store = self.store
        if store is None:
            return []
        story_ids = [event for step in incident["story"] for event in step["events"]]
        wanted = list(dict.fromkeys(story_ids + incident["events"][-400:]))[:1500]
        if not wanted:
            return []
        placeholders = ", ".join("?" for _ in wanted)
        rows = store.db.execute(
            "SELECT id, timestamp, host, source, event_type, outcome, user, src_ip, src_host, raw "
            f"FROM events WHERE id IN ({placeholders}) ORDER BY timestamp, id",
            wanted,
        )
        return [dict(row) for row in rows]

    async def restore(self, request):
        """Queue restoration of the accounts and addresses held for an incident."""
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
        """Validate and save an analyst's incident status and note."""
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
