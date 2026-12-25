"""ERP on erp01: orders, stock, vehicles, invoices, payments and a diagnostics page."""
from __future__ import annotations

import time

from aiohttp import web

from ..core.clients import sql
from ..shell.linux import LinuxShell
from .base import WebService, back, signed_in

MODULES = {
    "orders": ("Orders", ["id", "customer", "service", "pallets", "status", "created_by", "created"], ["new", "planned", "shipped", "closed"]),
    "inventory": ("Inventory", ["id", "sku", "description", "bay", "quantity"], None),
    "vehicles": ("Vehicles", ["id", "plate", "type", "depot", "status"], ["available", "on route", "in workshop"]),
    "invoices": ("Invoices", ["id", "number", "customer", "amount", "status", "due"], ["draft", "sent", "paid", "overdue"]),
    "payments": ("Payments", ["id", "supplier", "amount", "reference", "status", "created_by", "approved_by", "created"], None),
}


class ErpService(WebService):
    name, title, template, login_service = "erp", "ERP", "erp.html", "erp"
    program = "gunicorn: erp"
    config_file = "/srv/erp/config.ini"

    def routes(self, router) -> None:
        router.add_get("/", self.home)
        router.add_get("/m/{module}", self.module)
        router.add_post("/m/{module}/update", self.update)
        router.add_post("/orders/new", self.new_order)
        router.add_post("/payments/new", self.new_payment)
        router.add_post("/payments/approve", self.approve_payment)
        router.add_get("/diagnostics", self.diagnostics)
        router.add_post("/diagnostics", self.diagnostics)

    def nav(self, user):
        items = [("/", "Overview")] + [(f"/m/{key}", spec[0]) for key, spec in MODULES.items() if self.can(user, "erp.use", key)]
        return items + ([("/diagnostics", "Diagnostics")] if self.can(user, "erp.use", "diagnostics") else [])

    @signed_in
    async def home(self, request):
        modules = [k for k in MODULES if self.can(request["user"], "erp.use", k)]
        counts = [(MODULES[m][0], m, (await self.rows(f"SELECT count(*) AS n FROM {m}"))[0]["n"]) for m in modules]
        return self.page(request, view="home", counts=counts)

    @signed_in
    async def module(self, request):
        key, user = request.match_info["module"], request["user"]
        if key not in MODULES:
            raise web.HTTPNotFound(reason="There is no such module.")
        self.require(request, "erp.use", key)
        text = request.query.get("q", "")[:80]
        columns = MODULES[key][1]
        where = sql(" WHERE " + " OR ".join(f"{c} LIKE ?" for c in columns), *[f"%{text}%"] * len(columns)) if text else ""
        rows = (await self.query(f"SELECT {', '.join(columns)} FROM {key}{where} ORDER BY id DESC LIMIT 100"))[0].dicts()
        suppliers = await self.rows("SELECT name FROM suppliers ORDER BY name") if key == "payments" else []
        return self.page(request, view="module", key=key, heading=MODULES[key][0], columns=columns, rows=rows, q=text, note=request.query.get("note", ""), suppliers=suppliers,
                         states=MODULES[key][2], may_edit=self.can(user, "erp.edit", key), may_create=self.can(user, "payment.create", "new"), may_approve=self.can(user, "payment.approve", "any"))

    @signed_in
    async def update(self, request):
        key, form = request.match_info["module"], await request.post()
        if key not in MODULES or key == "payments":
            raise web.HTTPNotFound(reason="Nothing to change here.")
        self.require(request, "erp.edit", key)
        number, value = int(form.get("id", 0)), str(form.get("value", ""))
        if key == "inventory":
            await self.rows("UPDATE inventory SET quantity = ? WHERE id = ?", max(int(value), 0), number)
        elif value in MODULES[key][2]:
            await self.rows(f"UPDATE {key} SET status = ? WHERE id = ?", value, number)
        else:
            raise web.HTTPBadRequest(reason="That status does not exist.")
        self.log(f"update module={key} id={number} value={value!r} user={request['user'].username}")
        raise back(request, f"/m/{key}", f"Record {number} saved.")

    @signed_in
    async def new_order(self, request):
        self.require(request, "erp.edit", "orders")
        form = await request.post()
        await self.rows("INSERT INTO orders(customer, service, pallets, status, created_by, created) VALUES(?, ?, ?, 'new', ?, ?)",
                        str(form.get("customer", ""))[:80], str(form.get("service", "standard"))[:20], int(form.get("pallets") or 1), request["user"].username, time.strftime("%Y-%m-%d"))
        self.log(f"order created user={request['user'].username}")
        raise back(request, "/m/orders", "Order created.")

    @signed_in
    async def new_payment(self, request):
        self.require(request, "payment.create", "new")
        form = await request.post()
        supplier, amount = str(form.get("supplier", "")), int(form.get("amount") or 0)
        if amount <= 0 or not await self.rows("SELECT id FROM suppliers WHERE name = ?", supplier):
            raise back(request, "/m/payments", "Choose a supplier and an amount.")
        created = await self.rows("INSERT INTO payments(supplier, amount, reference, status, created_by, created) "
                                  "VALUES(?, ?, ?, 'pending', ?, ?) RETURNING id",
                                  supplier, amount, f"PAY-{int(time.time()) % 1000000}", request["user"].username, time.strftime("%Y-%m-%d"))
        self.log(f"payment created supplier={supplier!r} amount={amount} user={request['user'].username}")
        answer = back(request, "/m/payments", "Payment created. A finance approver must release it.")
        answer.headers["Location"] += f"#payment-{created[0]['id']}"
        raise answer

    @signed_in
    async def approve_payment(self, request):
        user, number = request["user"], int((await request.post()).get("id", 0))
        self.require(request, "payment.approve", str(number))
        found = await self.rows("SELECT created_by, status FROM payments WHERE id = ?", number)
        if not found or found[0]["status"] != "pending":
            raise back(request, "/m/payments", "That payment is not waiting for approval.")
        if found[0]["created_by"] == user.username:
            self.log(f"separation of duties: {user.username} tried to approve own payment {number}")
            raise web.HTTPForbidden(reason="You cannot approve a payment you created.")
        await self.rows("UPDATE payments SET status = 'approved', approved_by = ? WHERE id = ?", user.username, number)
        self.log(f"payment approved id={number} user={user.username}")
        raise back(request, "/m/payments", f"Payment {number} approved.")

    @signed_in
    async def diagnostics(self, request):
        self.require(request, "erp.use", "diagnostics")
        target = str((await request.post()).get("host", "")) if request.method == "POST" else ""
        output = ""
        if target:
            # Deliberate weakness W-03: the address is pasted into a shell command.
            command = f"ping -c 3 {target}"
            self.log(f"diagnostics user={request['user'].username} command={command!r}")
            result = await LinuxShell(self.company, self.host, "www-data", request.remote, cwd="/srv/erp").execute(command)
            output = result.out + result.err
        return self.page(request, view="diagnostics", target=target, output=output)
