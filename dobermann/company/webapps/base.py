"""Shared plumbing for the company's web applications."""
from __future__ import annotations

import configparser
import datetime as dt
import functools
import time
import warnings
from typing import Any

from aiohttp import web
from jinja2 import Environment, FileSystemLoader, select_autoescape

from ..core import clients
from ..core.host import Service
from ..core.settings import PACKAGE
from ..core.tls import server_context

warnings.filterwarnings("ignore", category=web.NotAppKeyWarning)      # plain string keys are fine here

ENV = Environment(loader=FileSystemLoader(PACKAGE / "webapps" / "templates"), autoescape=select_autoescape(["html"]), trim_blocks=True, lstrip_blocks=True)
ENV.filters["when"] = lambda ts: time.strftime("%d %b %H:%M", time.localtime(ts)) if ts else "-"
ENV.filters["money"] = lambda n: f"£{int(n):,}"
ALIASES = {"web01": "www", "api01": "api", "vpn01": "vpn", "mail01": "mail", "intra01": "intranet", "erp01": "erp"}


class WebService(Service):
    program, run_as = "nginx: master process", "www-data"
    title = "App"
    template = "base.html"
    login_service = ""                          # policy action login.<service>
    config_file = ""                            # holds this app's database login

    async def open(self) -> None:
        app = web.Application(middlewares=[self._middleware], client_max_size=8 * 2 ** 20)
        if self.login_service:
            app.router.add_get("/login", self.login_page)
            app.router.add_post("/login", self.login_submit)
            app.router.add_get("/logout", self.logout)
        self.routes(app.router)
        self.runner = web.AppRunner(app, access_log=None, handle_signals=False)
        await self.runner.setup()
        names = [f"{n}.{self.company.domain}" for n in (self.host.name, ALIASES.get(self.host.name)) if n]
        for port in self.ports:
            tls = server_context(self.company.state / "tls", self.host.name, self.host.ip, names) if port == 443 else None
            self.servers.append(await self.company.fabric.listen(self.host.name, port, self.runner.server, ssl=tls))

    async def closed(self) -> None:
        if getattr(self, "runner", None):
            await self.runner.cleanup()
            self.runner = None

    def routes(self, router) -> None:
        raise NotImplementedError

    # -- request handling ----------------------------------------------------------
    @web.middleware
    async def _middleware(self, request: web.Request, handler):
        request["user"] = None
        if self.login_service:
            session = self.company.sessions.get(request.cookies.get("session"), self.login_service)
            if session:
                request["session"], request["user"] = session, self.company.directory.get(session.user)
        try:
            response = await handler(request)
        except web.HTTPException as problem:
            response = problem
            if problem.status >= 400:
                response = self.problem(request, problem.status, problem.reason)
        except clients.PgError as problem:
            self.log(f"database error: {problem}")
            response = self.problem(request, 500, f"Database error: {problem}")
        except clients.NetError as problem:
            self.log(f"upstream error: {problem}")
            response = self.problem(request, 502, "A system this page depends on is not answering.")
        response.headers["Server"] = "nginx/1.22.1"
        user = request["user"].username if request["user"] else request.get("who", "-")
        self.host.log.access(request.remote, user, request.method, request.path_qs, response.status, len(response.body or b"") if isinstance(response, web.Response) else 0,
                             request.headers.get("Referer", "-"), request.headers.get("User-Agent", "-"))
        if isinstance(response, web.HTTPException):
            raise response
        return response

    def problem(self, request, status: int, message: str) -> web.Response:
        return self.page(request, "message.html", status=status, heading={401: "Please log in", 403: "Access denied", 404: "Page not found"}.get(status, "Something went wrong"), message=message)

    def log(self, message: str) -> None:
        self.host.log.syslog(f"{self.name}.log", self.name, message)

    def nav(self, user) -> list[tuple[str, str]]:
        return []

    def page(self, request, template: str | None = None, status: int = 200, **values: Any) -> web.Response:
        user = request.get("user")
        text = ENV.get_template(template or self.template).render(
            app=self.title, company=self.company, domain=self.company.domain, user=user, path=request.path, nav=self.nav(user) if user else [], today=dt.date.today(), **values)
        return web.Response(text=text, content_type="text/html", status=status)

    def can(self, user, action: str, resource: str, quiet: bool = True) -> bool:
        return self.company.policy.authorize(user, action, resource, quiet=quiet)

    def require(self, request, action: str, resource: str) -> None:
        if not self.can(request["user"], action, resource, quiet=False):
            self.log(f"access denied user={request['user'].username} action={action} resource={resource} src={request.remote}")
            raise web.HTTPForbidden(reason="Your role does not allow this.")

    # -- login --------------------------------------------------------------------------
    async def login_page(self, request) -> web.Response:
        return self.page(request, "login.html", error="", ask_code=False, username="")

    async def login_submit(self, request) -> web.Response:
        form = await request.post()
        name, password, code = (str(form.get(k, "")) for k in ("username", "password", "code"))
        result = self.company.directory.authenticate(name, password, self.login_service, self.host.name, request.remote, code.strip() or None)
        if not result.ok:
            if result.reason != "one-time code required":
                self.log(f"login failed user={name!r} src={request.remote} reason=\"{result.reason}\"")
            shown = {"one-time code required": "Enter the code from your authenticator app.", "password expired": "Your password has expired. Change it on the intranet.",
                     "wrong one-time code": "That code is not right. Try the next one.", "not authorised": "Your role does not include this system."}.get(result.reason, "The user name or password is wrong, or the account is locked.")
            return self.page(request, "login.html", status=401, error=shown, ask_code=result.needs_code, username=name)
        session = self.company.sessions.open(result.user.username, self.login_service, self.host.name, request.remote)
        self.log(f"login ok user={result.user.username} src={request.remote}")
        await self.on_login(session, result.user, password)
        answer = web.HTTPFound("/")
        answer.set_cookie("session", session.id, httponly=True, samesite="Lax", path="/")
        request["user"] = result.user
        return answer

    async def on_login(self, session, user, password: str) -> None:
        """Hook for applications that prepare something at login."""

    async def logout(self, request) -> web.Response:
        if request.get("session"):
            self.company.sessions.end(request["session"])
        answer = web.HTTPFound("/login")
        answer.del_cookie("session")
        return answer

    # -- database ---------------------------------------------------------------------------
    async def query(self, text: str) -> list[clients.PgResult]:
        """Uses the login in this host's own config file, over the network."""
        config = configparser.ConfigParser(interpolation=None)
        config.read_string(self.host.vfs.read_text(self.config_file))
        db = config["database"]
        return await clients.pg_query(self.company.fabric, self.host.ip, db["host"], db["user"], db["password"], db["name"], text, self.name)

    async def rows(self, text: str, *values) -> list[dict]:
        return (await self.query(clients.sql(text, *values)))[0].dicts()


def signed_in(handler):
    """Redirects visitors without a session to the login page."""
    @functools.wraps(handler)
    async def wrapped(self, request):
        if request["user"] is None:
            raise web.HTTPFound("/login")
        return await handler(self, request)
    return wrapped


def back(request, path: str, note: str = "") -> web.HTTPFound:
    from urllib.parse import quote
    return web.HTTPFound(f"{path}{'&' if '?' in path else '?'}note={quote(note)}" if note else path)
