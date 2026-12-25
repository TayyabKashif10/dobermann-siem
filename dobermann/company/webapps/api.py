"""Customer REST API on api01."""
from __future__ import annotations

import hashlib
import json
import random
import secrets
import time

from aiohttp import web

from ..core import clients
from .base import WebService


class ApiService(WebService):
    name, title = "api", "Brackenfield API"
    program = "gunicorn: api"
    config_file = "/srv/api/config.ini"

    def routes(self, router) -> None:
        router.add_get("/", self.index)
        router.add_get("/v1/health", self.health)
        router.add_post("/v1/token", self.token)
        router.add_get("/v1/shipments", self.shipments)
        router.add_post("/v1/shipments", self.book)
        router.add_get("/v1/shipments/{id:\\d+}", self.shipment)
        router.add_post("/v1/quotes", self.quote)

    def problem(self, request, status, message):
        return web.json_response({"error": message}, status=status)

    async def index(self, request):
        return web.json_response({"name": self.title, "version": "1", "login": "POST /v1/token {email, password}, or send X-API-Key",
                                  "endpoints": ["GET /v1/health", "GET /v1/shipments", "GET /v1/shipments/{id}", "POST /v1/shipments", "POST /v1/quotes"]})

    async def health(self, request):
        return web.json_response({"status": "ok", "time": int(time.time())})

    async def body(self, request) -> dict:
        try:
            data = await request.json()
        except (json.JSONDecodeError, UnicodeDecodeError):
            data = None
        if not isinstance(data, dict):
            raise web.HTTPBadRequest(reason="Send a JSON object.")
        return data

    async def token(self, request):
        data = await self.body(request)
        email, password = str(data.get("email", "")).lower(), str(data.get("password", ""))
        request["who"] = email or "-"
        found = await self.rows("SELECT customer_id FROM portal_users WHERE email = ? AND password_md5 = ?", email, hashlib.md5(password.encode()).hexdigest())
        if not found:
            self.log(f"token refused email={email!r} src={request.remote}")
            raise web.HTTPUnauthorized(reason="Wrong e-mail address or password.")
        token = secrets.token_hex(20)
        await clients.redis(self.company.fabric, self.host.ip, "cache01", "SET", f"tok:{token}", f"{found[0]['customer_id']}|{email}", "EX", "3600")
        self.log(f"token issued email={email!r} src={request.remote}")
        return web.json_response({"token": token, "expires_in": 3600})

    async def customer(self, request) -> int:
        """Customer number from a bearer token or an API key."""
        value, header = None, request.headers.get("Authorization", "")
        if header.startswith("Bearer "):
            value = await clients.redis(self.company.fabric, self.host.ip, "cache01", "GET", "tok:" + header[7:])
        elif key := request.headers.get("X-API-Key"):
            found = await self.rows("SELECT customer_id, email FROM portal_users WHERE api_key = ?", key)
            value = f"{found[0]['customer_id']}|{found[0]['email']}" if found else None
        if not isinstance(value, str) or "|" not in value:
            self.log(f"unauthenticated request src={request.remote} path={request.path}")
            raise web.HTTPUnauthorized(reason="Send a valid token or API key.")
        number, request["who"] = value.split("|", 1)
        return int(number)

    async def shipments(self, request):
        return web.json_response(await self.rows("SELECT * FROM shipments WHERE customer_id = ? ORDER BY id", await self.customer(request)))

    async def shipment(self, request):
        await self.customer(request)
        # Deliberate weakness W-02: any customer may read any shipment by number.
        found = await self.rows("SELECT * FROM shipments WHERE id = ?", int(request.match_info["id"]))
        if not found:
            raise web.HTTPNotFound(reason="No such shipment.")
        return web.json_response(found[0])

    async def book(self, request):
        customer, data = await self.customer(request), await self.body(request)
        try:
            weight, value = int(data["weight_kg"]), int(data.get("declared_value", 0))
            origin, destination = str(data["origin"])[:60], str(data["destination"])[:60]
        except (KeyError, ValueError, TypeError):
            raise web.HTTPBadRequest(reason="Give origin, destination and weight_kg.") from None
        reference = f"BF-{random.randint(200000, 999999)}"
        await self.rows("INSERT INTO shipments(ref, customer_id, origin, destination, weight_kg, status, eta, declared_value) VALUES(?, ?, ?, ?, ?, 'booked', ?, ?)",
                        reference, customer, origin, destination, weight, time.strftime("%Y-%m-%d", time.localtime(time.time() + 3 * 86400)), value)
        return web.json_response((await self.rows("SELECT * FROM shipments WHERE ref = ?", reference))[0], status=201)

    async def quote(self, request):
        customer, data = await self.customer(request), await self.body(request)
        try:
            weight = int(data["weight_kg"])
            origin, destination = str(data["origin"])[:60], str(data["destination"])[:60]
        except (KeyError, ValueError, TypeError):
            raise web.HTTPBadRequest(reason="Give origin, destination and weight_kg.") from None
        price = 45 + weight // 12
        await self.rows("INSERT INTO quotes(customer_id, origin, destination, weight_kg, price, created) VALUES(?, ?, ?, ?, ?, ?)",
                        customer, origin, destination, weight, price, time.strftime("%Y-%m-%d"))
        return web.json_response({"price": price, "currency": "GBP"}, status=201)
