"""Public website and customer portal on web01."""
from __future__ import annotations

import hashlib
import secrets
import time

from aiohttp import web

from ..core import clients
from .base import WebService


class SiteService(WebService):
    name, title, template = "www", "Brackenfield Logistics", "site.html"
    config_file = "/var/www/site/config.ini"

    def routes(self, router) -> None:
        for path, view in (("/", "home"), ("/services", "services"), ("/contact", "contact"), ("/portal/login", "login")):
            router.add_get(path, self._static(view))
        router.add_get("/robots.txt", self.robots)
        router.add_get("/track", self.track)
        router.add_post("/contact", self.contact)
        router.add_post("/portal/login", self.portal_login)
        router.add_get("/portal", self.portal)
        router.add_get("/portal/logout", self.portal_logout)

    def _static(self, view: str):
        async def show(request):
            return self.page(request, view=view, error="", sent=False)
        return show

    async def robots(self, request):
        return web.Response(text=self.host.vfs.read_text("/var/www/site/robots.txt"))

    async def track(self, request):
        reference = request.query.get("ref", "").strip()
        found, error = [], ""
        if reference:
            # Deliberate weakness W-01: the reference goes into the query unescaped.
            statement = f"SELECT ref, origin, destination, status, eta FROM shipments WHERE ref = '{reference}'"
            try:
                found = (await self.query(statement))[0].rows
            except clients.PgError as problem:
                error = f"Database error: {problem}"
                self.log(f"query failed: {problem} | {statement}")
        return self.page(request, view="track", reference=reference, found=found, error=error)

    async def contact(self, request):
        form = await request.post()
        name, email, message = (str(form.get(k, "")).strip()[:4000] for k in ("name", "email", "message"))
        if not (name and "@" in email and message):
            return self.page(request, view="contact", error="Please fill in every field.", sent=False, status=400)
        await self.rows("INSERT INTO contact_messages(name, email, message, created) VALUES(?, ?, ?, ?)", name, email, message, time.strftime("%Y-%m-%d %H:%M"))
        await clients.send_mail(self.company.fabric, self.host.ip, "mail01", f"website@{self.company.domain}", [f"support@{self.company.domain}"],
                                f"Website message from {name}", f"From: {name} <{email}>\n\n{message}\n")
        return self.page(request, view="contact", error="", sent=True)

    # -- customer portal: sessions live in the shared cache -----------------------------
    async def portal_login(self, request):
        form = await request.post()
        email, password = str(form.get("email", "")).strip().lower(), str(form.get("password", ""))
        request["who"] = email or "-"
        found = await self.rows("SELECT customer_id, name, email FROM portal_users WHERE email = ? AND password_md5 = ?", email, hashlib.md5(password.encode()).hexdigest())
        if not found:
            self.log(f"portal login failed email={email!r} src={request.remote}")
            return self.page(request, view="login", error="The e-mail address or password is wrong.", status=401)
        token = secrets.token_hex(16)
        await clients.redis(self.company.fabric, self.host.ip, "cache01", "SET", f"sess:{token}", f"{found[0]['customer_id']}|{email}", "EX", "1800")
        await self.rows("UPDATE portal_users SET last_login = ? WHERE email = ?", time.strftime("%Y-%m-%d %H:%M"), email)
        self.log(f"portal login ok email={email!r} src={request.remote}")
        answer = web.HTTPFound("/portal")
        answer.set_cookie("portal", token, httponly=True, samesite="Lax")
        return answer

    async def portal(self, request):
        token = request.cookies.get("portal", "")
        value = await clients.redis(self.company.fabric, self.host.ip, "cache01", "GET", f"sess:{token}") if token else None
        if not isinstance(value, str) or "|" not in value:
            raise web.HTTPFound("/portal/login")
        customer_id, email = value.split("|", 1)
        request["who"] = email
        customer = (await self.rows("SELECT * FROM customers WHERE id = ?", int(customer_id)))[0]
        shipments = await self.rows("SELECT * FROM shipments WHERE customer_id = ? ORDER BY eta DESC", int(customer_id))
        return self.page(request, view="portal", customer=customer, email=email, shipments=shipments)

    async def portal_logout(self, request):
        if token := request.cookies.get("portal"):
            await clients.redis(self.company.fabric, self.host.ip, "cache01", "DEL", f"sess:{token}")
        raise web.HTTPFound("/portal/login")
