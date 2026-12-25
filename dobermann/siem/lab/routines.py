"""Ordinary work for training: what the SIEM must leave alone. It includes the cases
that look like trouble, because those are the ones that teach something."""
from __future__ import annotations

import json
from typing import Awaitable, Callable
from urllib.parse import quote

from .attacks import tries
from .drivers import Lab

ROUTINES: dict[str, Callable[[Lab], Awaitable[None]]] = {}
OFFICE = ["Meeting notes", "Rota", "Checklist", "Minutes", "Draft", "Quote", "Summary", "Plan"]


def routine(function):
    ROUTINES[function.__name__] = function
    return function


def worker(lab: Lab, *depts: str):
    user = lab.someone(lab.rng.choice(depts or ("warehouse", "sales", "support", "operations", "finance", "hr")))
    return user, lab.desk(user), lab.company.directory.users[user]


async def open_page(place, host: str, user: str, *paths: str) -> str:
    cookie = await place.login(host, user)
    for path in paths:
        await tries(place.get(f"https://{host}{path}", cookie))
    return cookie


@routine
async def office_morning(lab):
    user, desk, person = worker(lab)
    await tries(desk.dns(f"intranet.{lab.company.domain}"))
    await open_page(desk, "intra01", user, *lab.rng.sample(["/", "/people", "/policies", "/me", "/documents"], lab.rng.randint(1, 4)))
    if lab.rng.random() < .7:
        cookie = await open_page(desk, "mail01", user, "/")
        for _ in range(lab.rng.randint(0, 3)):
            await desk.webmail(cookie, f"{lab.someone()}@{lab.company.domain}", lab.rng.choice(OFFICE), "See you at ten.")


@routine
async def mistyped_password(lab):
    user, desk, person = worker(lab)
    host = lab.rng.choice(["intra01", "mail01", "erp01"])
    right = lab.password(user)
    for _ in range(lab.rng.choice([1, 1, 2, 2, 3])):
        await tries(desk.login(host, user, right[:-1] if lab.rng.random() < .5 else right.lower()))
    await open_page(desk, host, user, "/")


@routine
async def mistyped_password_at_home(lab):
    user, _, person = worker(lab)
    home = lab.outside()
    host = lab.rng.choice(["mail01", "vpn01"])
    for _ in range(lab.rng.choice([1, 2])):
        await tries(home.login(host, user, lab.password(user) + "x", code=None))
    await open_page(home, host, user, "/")


@routine
async def fumbled_code(lab):
    user, _, person = worker(lab)
    home = lab.outside()
    await tries(home.login("vpn01", user, code=None))
    for _ in range(lab.rng.choice([0, 1, 1, 2])):
        await tries(home.login("vpn01", user, code="000000"))
    async with home.vpn(user) as inside:
        await open_page(inside, "intra01", user, "/")


@routine
async def home_worker(lab):
    user, _, person = worker(lab)
    async with lab.outside().vpn(user, prompted=lab.rng.random() < .8) as inside:
        async with inside.share(user) as share:
            for name in lab.rng.sample(["public", "projects", person.dept], lab.rng.randint(1, 3)):
                files = [f["name"] for f in await share.list(name) if not f["dir"]]
                for file in lab.rng.sample(files, min(len(files), lab.rng.randint(0, 2))):
                    await tries(share.read(name, file))
        if lab.rng.random() < .6:
            await open_page(inside, "intra01", user, "/", "/me")
        if lab.rng.random() < .3 and person.dept in ("sales", "operations", "warehouse"):
            await open_page(inside, "erp01", user, "/", "/m/orders")


@routine
async def contractor_visit(lab):
    user = lab.someone(kind="contractor")
    async with lab.outside().vpn(user) as inside:
        async with inside.share(user) as share:
            await share.list("projects")
            await tries(share.list("projects", "TMS migration"))
            for path in lab.rng.sample(["TMS migration/plan.csv", "Hull depot/layout.txt"], lab.rng.randint(1, 2)):
                await tries(share.read("projects", path))


@routine
async def file_work(lab):
    user, desk, person = worker(lab)
    async with desk.share(user) as share:
        names = [("public", "Holiday calendar.csv"), ("public", "Phone list.csv")]
        for area in ("projects", person.dept):
            names += [(area, f["name"]) for f in await share.list(area) if not f["dir"]]
        for area, name in lab.rng.sample(names, min(len(names), lab.rng.randint(1, 5))):
            await tries(share.read(area, name))
        mine = [(lab.rng.choice(["projects", person.dept]), f"{lab.rng.choice(OFFICE)} {lab.rng.randint(1, 999)}.{lab.rng.choice(['txt', 'csv', 'docx'])}") for _ in range(lab.rng.randint(0, 4))]
        for area, name in mine:
            await tries(share.write(area, name, b"Agenda\n" * 20))
        for area, name in mine[:lab.rng.randint(0, 3)]:
            await tries(share.delete(area, name))


@routine
async def print_something(lab):
    user, desk, person = worker(lab)
    async with desk.share(user) as share:
        area = lab.rng.choice(["public", person.dept])
        files = [f["name"] for f in await share.list(area) if not f["dir"]]
        data = await share.read(area, lab.rng.choice(files))
    await tries(desk.get("http://prn01/"))
    for _ in range(lab.rng.choice([1, 1, 2])):
        await desk.print(data)


@routine
async def erp_shift(lab):
    dept, module, values = lab.rng.choice([("operations", "orders", ["planned", "shipped"]), ("operations", "vehicles", ["available", "on route"]), ("warehouse", "inventory", ["120", "80", "44"]),
                                           ("sales", "orders", ["planned"]), ("finance", "invoices", ["sent", "paid"])])
    user, desk, person = worker(lab, dept)
    cookie = await open_page(desk, "erp01", user, "/", f"/m/{module}")
    for _ in range(lab.rng.randint(1, 6)):
        await tries(desk.form(f"https://erp01/m/{module}/update", {"id": lab.rng.randint(1, 30), "value": lab.rng.choice(values)}, cookie))
    if module == "orders":
        for _ in range(lab.rng.randint(0, 4)):
            await tries(desk.form("https://erp01/orders/new", {"customer": "Vale Packaging", "service": "standard", "pallets": lab.rng.randint(1, 20)}, cookie))


@routine
async def reachability_check(lab):
    user, desk, person = worker(lab)
    cookie = await open_page(desk, "erp01", user, "/diagnostics")
    for host in lab.rng.sample(["db01", "files01", "edi.partner.example", "mail01", lab.ip("erp01")], lab.rng.randint(1, 3)):
        await tries(desk.form("https://erp01/diagnostics", {"host": host}, cookie))


@routine
async def finance_run(lab):
    clerk, boss = lab.someone("finance"), lab.staff(role="finance-approver")[0]
    desk = lab.desk(clerk)
    cookie, numbers = await open_page(desk, "erp01", clerk, "/m/payments"), []
    for _ in range(lab.rng.randint(1, 4)):
        reply = await desk.form("https://erp01/payments/new", {"supplier": lab.rng.choice(["Northern Fuels", "PalletWorks", "Tyre & Tread Co"]), "amount": lab.rng.randint(3, 220) * 100}, cookie)
        numbers.append(int(reply.header("Location").rpartition("payment-")[2]))
    office = lab.desk(boss)
    approval = await open_page(office, "erp01", boss, "/m/payments")
    for number in numbers:
        await office.form("https://erp01/payments/approve", {"id": number}, approval)


@routine
async def hr_day(lab):
    user = lab.someone("hr")
    desk = lab.desk(user)
    cookie = await open_page(desk, "intra01", user, "/hr")
    for other in lab.rng.sample(lab.staff(), lab.rng.randint(1, 7)):
        await tries(desk.get(f"https://intra01/hr/{other}", cookie))
    if lab.rng.random() < .4:
        async with desk.share(user) as share:
            await share.list("hr")
            await tries(share.read("hr", "Salary review.csv"))
    if lab.rng.random() < .3:
        await tries(desk.sql(user, "hr", "SELECT username, first_day, last_day FROM leave_requests WHERE status = 'pending'"))


@routine
async def manager_day(lab):
    boss = lab.someone(role="manager")
    desk, team = lab.desk(boss), [u.username for u in lab.company.directory.users.values() if u.manager == boss and u.kind == "employee"]
    cookie = await open_page(desk, "intra01", boss, "/hr")
    for other in lab.rng.sample(team, min(len(team), lab.rng.randint(1, 5))):
        await tries(desk.get(f"https://intra01/hr/{other}", cookie))


@routine
async def helpdesk_call(lab):
    """A locked-out colleague rings; helpdesk unlocks or resets; the colleague logs in at their own desk."""
    helper = lab.someone(role="helpdesk")
    user, desk, person = worker(lab)
    for _ in range(lab.rng.choice([2, 5])):
        await tries(desk.login("intra01", user, "forgotten-it"))
    support = lab.desk(helper)
    cookie = await open_page(support, "intra01", helper, "/helpdesk", f"/helpdesk?q={user}")
    fresh = f"Harbor-Willow-{lab.rng.randint(1000, 9999)}"
    if lab.rng.random() < .5:
        await support.form("https://intra01/helpdesk", {"action": "unlock", "username": user}, cookie)
        await tries(desk.login("intra01", user))
    else:
        await support.form("https://intra01/helpdesk", {"action": "reset", "username": user, "password": fresh}, cookie)
        await tries(desk.login("intra01", user, fresh))
        if lab.rng.random() < .6:
            await tries(desk.form("https://intra01/password", {"username": user, "old": fresh, "new": f"Cedar-Lumen-{lab.rng.randint(1000, 9999)}"}))


@routine
async def password_renewal(lab):
    user, desk, person = worker(lab)
    if lab.rng.random() < .3:
        await tries(desk.form("https://intra01/password", {"username": user, "old": lab.password(user), "new": "short"}))
    fresh = f"Copper-Meadow-{lab.rng.randint(1000, 9999)}"
    await tries(desk.form("https://intra01/password", {"username": user, "old": lab.password(user), "new": fresh}))
    await tries(desk.login("intra01", user, fresh))


@routine
async def server_care(lab):
    """A systems administrator at work: through the jump host, with sudo, now and then a restart."""
    admin = lab.rng.choice(lab.staff(role="sysadmin", kind="admin"))
    host = lab.rng.choice(["web01", "files01", "erp01", "intra01", "mail01", "backup01", "cache01", "api01"])
    service = {"web01": "www", "files01": "ftp", "erp01": "erp", "intra01": "intranet", "mail01": "webmail", "cache01": "redis", "api01": "api"}.get(host, "ssh")
    work = ["uptime", "df -h", "free -m", "ps", "systemctl status " + service, "sudo -S tail -n 20 /var/log/syslog", "sudo -S tail -n 50 /var/log/auth.log", "ls /var/log", "sudo -S systemctl status " + service,
            "sudo -S grep error /var/log/syslog", "cat /etc/os-release", "hostname", "sudo -S ls -la /srv", "last", "who", "top"]
    commands = lab.rng.sample(work, lab.rng.randint(2, 6))
    if lab.rng.random() < .3 and service != "ssh":
        commands.append(f"sudo -S systemctl restart {service}")
    await tries(lab.desk(admin).ssh("jump01", admin, *lab.rng.sample(["uptime", "who", "id", "ls"], lab.rng.randint(1, 2))))
    await tries(lab.at("jump01").ssh(host, admin, *commands))


@routine
async def nightly_backup_check(lab):
    admin = lab.rng.choice(lab.staff(role="sysadmin", kind="admin"))
    await tries(lab.desk(admin).ssh("jump01", admin, *(["ls -l /opt/scripts/backup"] if lab.rng.random() < .5 else []), "sudo -S /opt/scripts/backup/run_backup.sh"))


@routine
async def database_care(lab):
    dba = lab.someone(role="dba", kind="admin")
    where = lab.at("jump01")
    if lab.rng.random() < .6:
        await tries(where.ssh("db01", dba, "uptime", "df -h", "sudo -S tail -n 20 /var/log/postgresql/postgresql.log"))
    for query in lab.rng.sample(["SELECT count(*) FROM orders", "SELECT count(*) FROM invoices", "ANALYZE", "SELECT status, count(*) FROM orders GROUP BY status", "CREATE INDEX IF NOT EXISTS orders_status ON orders(status)"], lab.rng.randint(1, 3)):
        await tries(where.sql(dba, "erp", query, lab.password(dba) + lab.code_for(dba, "postgres")))


@routine
async def network_care(lab):
    admin = lab.someone(role="netadmin", kind="admin")
    where = lab.at("jump01")
    commands = lab.rng.sample(["show version", "show rules", "show logging"], lab.rng.randint(1, 3))
    if lab.rng.random() < .3:
        commands += ["configure terminal", lab.rng.choice(["permit web01 mail01 25 website mail", "permit intra01 mail01 25 intranet mail", "deny vpn db01 5432 tighten", "permit backup01 files01 4450 backups"]), "exit", "write memory"]
    await tries(where.telnet(lab.rng.choice(["fw01", "fw01", "sw01"]) if commands[-1] != "write memory" else "fw01", admin, *commands))


@routine
async def analyst_review(lab):
    analyst = lab.someone(role="security-analyst")
    await tries(lab.desk(analyst).ssh("jump01", analyst, "who", "tail -n 40 /var/log/auth.log", "grep Failed /var/log/auth.log"))
    await tries(lab.at("jump01").ssh(lab.rng.choice(["dc01", "web01", "files01", "vpn01"]), analyst, "ls /var/log", "tail -n 100 /var/log/auth.log", "grep -c Accepted /var/log/auth.log"))


@routine
async def report_queries(lab):
    dept, database, queries = lab.rng.choice([
        ("sales", "customers", ["SELECT name, city FROM customers WHERE city = 'Leeds'", "SELECT count(*) FROM quotes", "SELECT ref, status FROM shipments WHERE status = 'in transit' LIMIT 20"]),
        ("finance", "erp", ["SELECT status, sum(amount) FROM invoices GROUP BY status", "SELECT * FROM payments WHERE status = 'pending'", "SELECT name FROM suppliers ORDER BY name"]),
        ("operations", "customers", ["SELECT ref, eta FROM shipments WHERE status = 'at depot'", "UPDATE shipments SET status = 'collected' WHERE id = 12"]),
        ("warehouse", "erp", ["SELECT sku, quantity FROM inventory WHERE quantity < 20", "SELECT bay, sum(quantity) FROM inventory GROUP BY bay"]),
        ("support", "customers", ["SELECT ref, status, eta FROM shipments WHERE customer_id = 4", "SELECT name, phone FROM customers WHERE id = 4"])])
    user = lab.someone(dept)
    for query in lab.rng.sample(queries, lab.rng.randint(1, len(queries))):
        await tries(lab.desk(user).sql(user, database, query))
    if lab.rng.random() < .3 and dept in ("sales", "operations", "support"):
        await tries(lab.desk(user).sql("svc_report", "customers", "SELECT ref, status FROM shipments ORDER BY id DESC LIMIT 5", app="report"))


@routine
async def website_visitor(lab):
    place = lab.outside()
    references = [f"BF-{100000 + lab.rng.randint(1, 400) * 37}", f"bf-{100000 + lab.rng.randint(1, 400) * 37}", "BF 100037", "100037", "BF-1OOO37", "parcel for O'Brien", "Jones & Son"]
    pages = ["/", "/services", "/contact", "/favicon.ico", "/portal/login"] + ["/track?ref=" + quote(r) for r in lab.rng.sample(references, 3)]
    for page in lab.rng.sample(pages, lab.rng.randint(2, 6)):
        await tries(place.get("http://web01" + page))
    if lab.rng.random() < .3:
        await tries(place.form("https://web01/contact", {"name": "Pat O'Neil", "email": "pat@shop.example", "message": "Where is my parcel? It's late."}))


@routine
async def search_engine(lab):
    place = lab.outside(agent="Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)")
    for page in lab.rng.sample(["/robots.txt", "/", "/services", "/contact", "/sitemap.xml", "/favicon.ico"], lab.rng.randint(3, 6)):
        await tries(place.get("http://web01" + page))


@routine
async def customer_on_portal(lab):
    place, (email, password) = lab.outside(), lab.customer()
    if lab.rng.random() < .35:
        await tries(place.portal_login(email, password + "1"))
    cookie = await place.portal_login(email, password)
    await tries(place.get("https://web01/portal", cookie))
    if lab.rng.random() < .5:
        await tries(place.get("https://web01/portal/logout", cookie))


@routine
async def customer_api(lab):
    place, (email, password) = lab.outside(agent="alderway-sync/2.1"), lab.customer()
    if lab.rng.random() < .5:
        key = {"X_API_Key": lab.company.credentials[email]["api_key"]}
    else:
        key = {"Authorization": "Bearer " + await place.api_token(email, password)}
    listed = json.loads((await place.get("https://api01/v1/shipments", **key)).text)
    if not isinstance(listed, list):
        raise ValueError(f"the API answered {listed}")
    mine = [s["id"] for s in listed]
    for number in lab.rng.sample(mine, min(len(mine), lab.rng.randint(0, 14))):
        await tries(place.get(f"https://api01/v1/shipments/{number}", **key))
    for _ in range(lab.rng.randint(0, 3)):
        order = json.dumps({"origin": "Leeds", "destination": "Hull", "weight_kg": lab.rng.randint(20, 900)}).encode()
        await tries(place.http("POST", "https://api01/v1/" + lab.rng.choice(["quotes", "shipments"]), order, Content_Type="application/json", **key))


@routine
async def monitoring(lab):
    place = lab.outside(agent="UptimeRobot/2.0")
    for _ in range(lab.rng.randint(2, 8)):
        await tries(place.get("https://api01/v1/health"))
        await tries(place.get("http://web01/"))


@routine
async def incoming_mail(lab):
    place, domain = lab.outside(), lab.company.domain
    for _ in range(lab.rng.randint(1, 3)):
        to = lab.rng.choice(["support", "sales", "careers", "accounts", lab.someone("sales"), lab.someone("finance")])
        await tries(place.mail(f"{lab.rng.choice(['jo', 'orders', 'kim'])}@{lab.rng.choice(['alderway', 'dunmore', 'pennine'])}.example", [f"{to}@{domain}"], "Delivery question", "Hello, when will it arrive?"))


@routine
async def own_desktop(lab):
    user, desk, person = worker(lab)
    commands = ["dir", "dir Documents", "type Documents\\notes.txt", "ipconfig", "dir \\\\files01\\projects", "copy \\\\files01\\public\\Phone_list.csv Documents", "hostname", "ping intra01", "type Desktop\\Welcome.txt"]
    start = desk if lab.rng.random() < .6 else None
    if start:
        async with start.desktop(person.workstation, user) as run:
            for command in lab.rng.sample(commands, lab.rng.randint(1, 5)):
                await tries(run(command))
    else:
        async with lab.outside().vpn(user, prompted=True) as inside:
            cookie = await inside.login("rdgw01", user)
            await tries(inside.get("https://rdgw01/", cookie))


@routine
async def share_document(lab):
    user, desk, person = worker(lab)
    cookie = await open_page(desk, "intra01", user, "/documents")
    for _ in range(lab.rng.randint(1, 3)):
        name = f"{lab.rng.choice(OFFICE)} {lab.rng.randint(1, 99)}.{lab.rng.choice(['pdf', 'docx', 'png', 'csv', 'xlsx'])}"
        await tries(desk.upload(cookie, name, b"%PDF-1.7 minutes\n" * lab.rng.randint(5, 400)))
        if lab.rng.random() < .5:
            await tries(desk.get(f"https://intra01/uploads/{quote(name)}", cookie))


@routine
async def address_lookup(lab):
    user, desk, person = worker(lab)
    for _ in range(lab.rng.randint(1, 3)):
        await tries(desk.ldap(user, query=f"(uid={lab.someone()})"))
    for name in lab.rng.sample(["intranet", "erp", "www", "files01", "printer", "mail"], lab.rng.randint(1, 4)):
        await tries(desk.dns(f"{name}.{lab.company.domain}"))


@routine
async def department_ftp(lab):
    user, desk, person = worker(lab)
    name = f"{lab.rng.choice(OFFICE)}{lab.rng.randint(1, 99)}.csv"
    await tries(desk.ftp(user, lab.password(user), ("list", f"/{person.dept}"), ("put", f"/{person.dept}/{name}", b"a,b\n1,2\n"), ("get", f"/{person.dept}/{name}")))


@routine
async def leave_request(lab):
    user, desk, person = worker(lab)
    cookie = await open_page(desk, "intra01", user, "/me")
    await tries(desk.form("https://intra01/leave", {"first": "2027-03-01", "last": "2027-03-05", "reason": "Holiday"}, cookie))
    await tries(desk.get("https://intra01/me", cookie))
