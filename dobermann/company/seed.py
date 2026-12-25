"""Creates the company's people, disks, databases and documents.

Everything comes from one fixed random seed, so every reset gives the same
people, passwords and records. Only dates move, because they count back from today.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import random
import sqlite3
import time
from typing import TYPE_CHECKING

from .core.directory import DAY, User, hash_password, new_totp_secret

if TYPE_CHECKING:
    from .runtime import Company

FIRST = """Aisha Ben Carla Daniel Elena Femi Grace Hassan Ines Jonah Keiko Liam Maya Nikhil Olive Pedro Quinn Rosa Samir Tessa
Umar Vera Wes Xenia Yusuf Zoe Anton Bridget Callum Divya Edgar Fiona Gareth Hana Ivan Joyce Karim Lena Marcus Nadia Oscar Priya
Rafael Sofia Tobias Ursula Victor Wanda Yara Zain""".split()
LAST = """Abbott Adeyemi Akhtar Alvarez Andersson Bailey Banerjee Barlow Becker Bennett Bianchi Blackwood Bose Brandt Byrne Calder
Castillo Chaudhry Chen Clarke Cooper Costa Dalton Darwish Dawson Dempsey Diaz Doyle Drummond Eklund Ellison Farouk Faulkner Ferreira
Fischer Fletcher Fraser Gallagher Garcia Ghosh Gibbons Goldberg Grant Gupta Haddad Hale Hansen Hart Hendricks Holloway Hughes Hussain
Ibrahim Iyer Jansen Jarvis Joshi Kaplan Kaur Keller Khan Kim Kowalski Kumar Lambert Larsen Lawson Lindqvist Lopez Lowell Macleod
Malik Marsh Martinez Mbeki Mehta Meyer Mistry Moreau Morgan Murphy Nakamura Navarro Nguyen Nolan Novak Nwosu Obrien Okafor Olsen
Osei Park Patel Pereira Petrov Pham Pierce Popescu Pritchard Quigley Rahman Ramirez Rao Reyes Riley Romano Rossi Russo Sandhu
Santos Schmidt Shah Sharma Silva Singh Sokolov Stewart Sutton Suzuki Takahashi Tanaka Thornton Torres""".split()
WORDS = """amber anchor barley beacon birch canyon cedar cobalt copper coral crimson delta ember falcon fennel flint garnet ginger
granite harbor hazel heron indigo jasper juniper kestrel lantern larch linen lumen maple marble meadow mosaic nectar nickel onyx
orchid osprey pebble pepper pewter quartz raven russet saffron sierra silver spruce summit thistle timber topaz velvet walnut willow""".split()
CITIES = ["Leeds", "Hull", "York", "Carlisle", "Preston", "Durham", "Sheffield", "Bradford", "Lancaster", "Wakefield", "Doncaster", "Harrogate"]
CUSTOMERS = ["Alderway Foods", "Birchline Interiors", "Cobble & Finch", "Dunmore Textiles", "Eastgate Pharma", "Fernhill Dairy",
             "Greyfriar Tools", "Hollins Brewery", "Ironbridge Cycles", "Jessop Ceramics", "Kingsway Paper", "Lowther Glass",
             "Millrace Coffee", "Nettlebed Nurseries", "Oakhurst Audio", "Pennine Outdoor", "Quayside Marine", "Ravensworth Steel",
             "Stonebeck Toys", "Tarn Valley Water", "Underhill Books", "Vale Packaging", "Whitcombe Seeds", "Yarrow Medical"]

DEPARTMENTS = {"operations": (26, "Operations", "ops"), "warehouse": (34, "Warehouse", "whs"), "sales": (18, "Sales", "sal"),
               "finance": (12, "Finance", "fin"), "hr": (8, "HR", "hr"), "it": (10, "IT", "it"), "support": (12, "Support", "sup")}
TITLES = {"operations": ["Dispatcher", "Route planner", "Fleet coordinator"], "warehouse": ["Warehouse operative", "Forklift driver", "Stock controller"],
          "sales": ["Account executive", "Sales associate"], "finance": ["Accounts assistant", "Payroll clerk", "Credit controller"],
          "hr": ["HR adviser", "Recruiter"], "support": ["Support agent", "Claims handler"]}
IT_JOBS = [("Helpdesk technician", {"helpdesk"}, None), ("Helpdesk technician", {"helpdesk"}, None), ("Helpdesk technician", {"helpdesk"}, None),
           ("Systems administrator", set(), "sysadmin"), ("Systems administrator", set(), "sysadmin"), ("Systems administrator", set(), "sysadmin"),
           ("Network administrator", set(), "netadmin"), ("Database administrator", set(), "dba"), ("Security analyst", {"security-analyst"}, None)]
SERVICE_ACCOUNTS = {"svc_web": "svc-web", "svc_api": "svc-api", "svc_erp": "svc-erp", "svc_intranet": "svc-intranet",
                    "svc_report": "svc-report", "svc_backup": "svc-backup"}

# The planted weaknesses. Tests and docs/WEAKNESSES.md refer to these names.
LEGACY_PASSWORDS = ["Summer2019", "Welcome1", "Brackenfield1", "Password123"]
CONTRACTOR_PASSWORD = "Autumn2021"
BACKUP_KEY = "/opt/scripts/backup/id_backup"


def rng_for(company: "Company", part: str) -> random.Random:
    return random.Random(f"{company.inventory['company']['seed']}:{part}")


def make_password(rng: random.Random) -> str:
    return f"{rng.choice(WORDS).title()}-{rng.choice(WORDS).title()}-{rng.randint(1000, 9999)}"


def people(company: "Company") -> None:
    rng, directory, domain = rng_for(company, "people"), company.directory, company.domain
    now, surnames = time.time(), LAST[:]
    rng.shuffle(surnames)
    credentials: dict[str, dict] = {}
    uid = 10000

    def add(username: str, name: str, password: str, age_days: float, **fields) -> User:
        nonlocal uid
        uid += 1
        user = directory.add(User(username, name, f"{username}@{domain}", uid=uid, password_set=now - age_days * DAY,
                                  password=hash_password(password, rng.randbytes(12)), totp_secret=new_totp_secret(username), **fields))
        credentials[username] = {"password": password, "kind": user.kind, "dept": user.dept}
        return user

    for dept, (size, label, short) in DEPARTMENTS.items():
        manager = ""
        for index in range(size):
            first, last = rng.choice(FIRST), surnames.pop()
            username, admin_role = (first[0] + last).lower(), None
            if index == 0:
                title = f"{label} manager"
                roles = {"employee", "manager", "finance-approver" if dept == "finance" else dept}
            elif dept == "it":
                title, extra, admin_role = IT_JOBS[index - 1]
                roles = {"employee", "it"} | extra
            else:
                title, roles = rng.choice(TITLES[dept]), {"employee", dept}
            user = add(username, f"{first} {last}", make_password(rng), rng.uniform(1, 45), dept=dept, title=title, manager=manager,
                       roles=roles, workstation=f"ws-{short}-{index + 1:02d}", phone=f"+44 1632 960{rng.randint(100, 999)}")
            manager = manager or username
            if admin_role:
                add("adm-" + username, f"{first} {last} (admin)", make_password(rng), rng.uniform(1, 45), kind="admin", dept="it",
                    title=title, manager=manager, roles={admin_role})

    # Gaps between policy and practice.
    staff = [u for u in directory.users.values() if u.kind == "employee" and "manager" not in u.roles and u.dept != "it"]
    legacy = [next(u for u in staff if u.dept == d) for d in ("warehouse", "operations", "sales", "support")]
    for user, password in zip(legacy, LEGACY_PASSWORDS):
        user.password, user.password_set, user.never_expires = hash_password(password), now - 1900 * DAY, True
        credentials[user.username]["password"] = password
    mover = [u for u in staff if u.dept == "sales"][3]
    mover.roles |= {"finance"}
    leaver = add("rpemberton", "Robin Pemberton", make_password(rng), 40, dept="finance", title="Credit controller",
                 roles={"employee", "finance"}, status="left")
    leaver.left_on = (dt.date.today() - dt.timedelta(days=38)).isoformat()

    for username, name, vendor in (("ext-dmercer", "Dana Mercer", "Northlink IT"), ("ext-jorlov", "Jules Orlov", "Northlink IT"),
                                   ("ext-psato", "Pat Sato", "Dockside Automation")):
        weak = username == "ext-dmercer"
        add(username, name, CONTRACTOR_PASSWORD if weak else make_password(rng), 30, kind="contractor", title=f"Contractor, {vendor}",
            roles={"contractor"}, expires_at=now + 365 * DAY)
    for username, role in SERVICE_ACCOUNTS.items():
        add(username, role.replace("svc-", "").title() + " service", make_password(rng), 200, kind="service", roles={role}, never_expires=True)

    directory.save(*directory.users.values())
    (company.state / "credentials.json").write_text(json.dumps(credentials, indent=1), "utf-8")
    company.credentials = credentials


# -- disks ---------------------------------------------------------------------
def disks(company: "Company") -> None:
    import asyncssh

    key = asyncssh.generate_private_key("ssh-ed25519", comment="svc_backup@backup01")
    for host in company.hosts.values():
        {"linux": _linux, "windows": _windows, "device": _device}[host.os](company, host)
    _databases(company)
    _special_files(company, key)
    _shares(company)
    for host in company.hosts.values():               # every host owns its required logs from the start
        for service in host.services:
            for file in company.policy.data["logging"]["required"].get(service, []):
                path = f"{host.log.folder}/{file}"
                if not host.vfs.exists(path):
                    host.vfs.write(path, "", "root", 0o640, save=False)
    company.save_rules()
    for host in company.hosts.values():
        host.vfs.save_meta()


def _linux(company: "Company", host) -> None:
    put, mk = host.vfs.write, host.vfs.mkdir
    for path in ("/bin", "/etc", "/home", "/opt", "/usr/bin", "/var/log", "/var/www", "/var/spool/cron", "/srv"):
        mk(path)
    mk("/root", "root", 0o700, save=False)
    mk("/tmp", "root", 0o777, save=False)
    passwd = ["root:x:0:0:root:/root:/bin/bash", "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin", "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin"]
    put("/etc/passwd", "\n".join(passwd) + "\n", save=False)
    put("/etc/shadow", "root:!:19700:0:99999:7:::\nwww-data:*:19700:0:99999:7:::\n", "root", 0o600, save=False)
    put("/etc/hostname", host.name + "\n", save=False)
    put("/etc/os-release", 'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nID=debian\nVERSION_ID="12"\n', save=False)
    put("/etc/resolv.conf", f"search {company.domain}\nnameserver {company.hosts['dc01'].ip}\n", save=False)
    put("/etc/hosts", f"127.0.0.1 localhost\n{host.ip} {host.name}.{company.domain} {host.name}\n", save=False)
    put("/etc/motd", f"{company.name} - {host.role}\nAuthorised use only. Activity on this system is logged.\n", save=False)
    put("/etc/sudoers", "root ALL=(ALL) ALL\n%sysadmin ALL=(ALL) ALL\n%dba ALL=(ALL) ALL\n" if host.name == "db01"
        else "root ALL=(ALL) ALL\n%sysadmin ALL=(ALL) ALL\n", "root", 0o600, save=False)
    for service in host.services:
        for file in company.policy.data["logging"]["required"].get(service, []):
            put(f"/var/log/{file}", "", "root", 0o640, save=False)


def _windows(company: "Company", host) -> None:
    put, mk = host.vfs.write, host.vfs.mkdir
    put("/C/Windows/System32/drivers/etc/hosts", "# Copyright (c) Microsoft Corp.\n127.0.0.1 localhost\n", save=False)
    put("/C/Windows/System32/winevt/Logs/Security.jsonl", "", "SYSTEM", 0o600, save=False)
    mk("/C/Users/Public")
    if not host.owner:
        return
    user, rng = company.directory.users[host.owner], rng_for(company, host.name)
    home = f"/C/Users/{user.username}"
    mk(home, user.username, 0o700, save=False)
    for folder in ("Desktop", "Documents", "Downloads"):
        mk(f"{home}/{folder}", user.username, save=False)
    put(f"{home}/Desktop/Welcome.txt", f"Hello {user.name},\n\nThis is your computer, {host.name}.\nHelpdesk: helpdesk@{company.domain}\n",
        user.username, save=False)
    notes = [f"Call {rng.choice(CUSTOMERS)} about {rng.choice(['late pallets', 'the new rate card', 'missing PODs', 'Friday collections'])}",
             f"Team meeting {rng.choice(['Monday', 'Tuesday', 'Thursday'])} 09:{rng.choice(['00', '15', '30'])}",
             f"{rng.choice(CITIES)} depot visit, book van", "Renew parking permit"]
    put(f"{home}/Documents/notes.txt", "\n".join(f"- {n}" for n in rng.sample(notes, 3)) + "\n", user.username, save=False)
    put(f"{home}/Documents/{user.dept}-tasks.csv", "task,due,status\n" + "".join(
        f"{rng.choice(['Review', 'Update', 'Send', 'Check'])} {rng.choice(['report', 'manifest', 'contract', 'timesheet'])} {n},"
        f"{(dt.date.today() + dt.timedelta(days=rng.randint(1, 30))).isoformat()},{rng.choice(['open', 'done'])}\n" for n in range(1, 7)),
        user.username, save=False)


def _device(company: "Company", host) -> None:
    host.vfs.mkdir("/var/log")
    host.vfs.mkdir("/config")
    host.vfs.mkdir("/spool")
    host.vfs.write("/config/local-users.json", json.dumps({"admin": "admin"} if host.name == "sw01" else {}), "root", 0o600, save=False)


def _special_files(company: "Company", key) -> None:
    hosts, creds = company.hosts, company.credentials
    domain = company.domain

    def db_config(host: str, path: str, account: str, database: str) -> None:
        hosts[host].vfs.write(path, f"[database]\nhost = db01.{domain}\nport = 5432\nname = {database}\nuser = {account}\n"
                              f"password = {creds[account]['password']}\n", "www-data", 0o640, save=False)

    db_config("web01", "/var/www/site/config.ini", "svc_web", "customers")
    db_config("api01", "/srv/api/config.ini", "svc_api", "customers")
    db_config("erp01", "/srv/erp/config.ini", "svc_erp", "erp")
    db_config("intra01", "/var/www/intranet/config.ini", "svc_intranet", "hr")
    hosts["web01"].vfs.write("/var/www/site/robots.txt", "User-agent: *\nDisallow: /portal\n", save=False)
    hosts["intra01"].vfs.mkdir("/var/www/intranet/uploads", "www-data", 0o755, save=False)
    hosts["cache01"].vfs.write("/etc/redis/redis.conf", "bind 0.0.0.0\nport 6379\nprotected-mode no\n# requirepass changeme\n", save=False)
    hosts["files01"].vfs.write("/etc/vsftpd.conf", "listen=YES\nanonymous_enable=YES\nanon_root=/srv/ftp\nanon_upload_dir=/incoming\nlocal_enable=YES\n", save=False)

    # Backups: the key on the jump host opens backup01, where sudo is too generous.
    jump, backup = hosts["jump01"].vfs, hosts["backup01"].vfs
    jump.write(BACKUP_KEY, key.export_private_key(), "root", 0o644, save=False)
    jump.write("/opt/scripts/backup/run_backup.sh", "#!/bin/bash\n# Starts the nightly job on backup01\n"
               f"ssh -i {BACKUP_KEY} svc_backup@backup01 'ls -l /backup/nightly'\n", "root", 0o755, save=False)
    backup.write("/home/svc_backup/.ssh/authorized_keys", key.export_public_key(), "svc_backup", 0o600, save=False)
    backup.set_meta("/home/svc_backup", "svc_backup", 0o700, save=False)
    backup.write("/etc/sudoers.d/backup", "svc_backup ALL=(root) NOPASSWD: /bin/cat, /bin/ls, /bin/tar\n", "root", 0o600, save=False)
    backup.mkdir("/backup/nightly", "root", 0o755, save=False)
    for name in ("customers", "erp", "hr"):
        with sqlite3.connect(hosts["db01"].vfs.real(f"/var/lib/postgresql/data/{name}.db")) as db:
            dump = "\n".join(line for line in db.iterdump())
        db.close()
        backup.write(f"/backup/nightly/{name}.sql", f"-- {name} dump, label: {'restricted' if name == 'hr' else 'confidential'}\n{dump}\n", "root", 0o600, save=False)


def _shares(company: "Company") -> None:
    vfs, rng, creds = company.hosts["files01"].vfs, rng_for(company, "shares"), company.credentials
    today = dt.date.today()
    put = lambda path, text: vfs.write(f"/srv/shares/{path}", text, "root", 0o640, save=False)
    for share in company.policy.data["classification"]["shares"]:
        vfs.mkdir(f"/srv/shares/{share}", "root", 0o750, save=False)
    for doc in company.policy.documents():
        put(f"public/policies/{doc['id']} {doc['title']}.txt", f"{doc['id']} {doc['title']}\n\n{doc['body']}\n")
    put("public/Holiday calendar.csv", "date,holiday\n" + "".join(f"{today.year + 1}-{d},{n}\n" for d, n in (("01-01", "New Year"), ("05-03", "May bank holiday"), ("12-25", "Christmas"))))
    put("public/Phone list.csv", "name,department,phone\n" + "".join(f"{u.name},{u.dept},{u.phone}\n" for u in company.directory.users.values() if u.phone))
    put("projects/TMS migration/deploy notes.txt",
        "TMS migration - working notes (Dana, Northlink IT)\n\n"
        "1. Reports read straight from the ERP database for now.\n"
        f"   host: db01.{company.domain}  port: 5432  database: erp\n"
        f"   user: svc_report\n   password: {creds['svc_report']['password']}\n"
        "2. TODO: move this into the vault before go-live!\n"
        "3. Integration endpoints are listed in the integration_settings table.\n")
    put("projects/TMS migration/plan.csv", "phase,owner,due\nDiscovery,Dana Mercer,done\nPilot,Jules Orlov,in progress\nCutover,IT,planned\n")
    put("projects/Hull depot/layout.txt", "Bay 1-4 inbound, bay 5-9 outbound, cold store at the north end.\n")
    put("operations/Routes this week.csv", "route,vehicle,driver_hours\n" + "".join(f"{rng.choice(CITIES)}-{rng.choice(CITIES)},BF{rng.randint(10, 99)} KLV,{rng.randint(5, 10)}\n" for _ in range(20)))
    put("warehouse/Stock count.csv", "bay,pallets\n" + "".join(f"{bay}{n},{rng.randint(0, 40)}\n" for bay in "ABCD" for n in range(1, 8)))
    put("sales/Pipeline.csv", "customer,stage,value\n" + "".join(f"{c},{rng.choice(['lead', 'quoted', 'won'])},{rng.randint(2, 90) * 1000}\n" for c in CUSTOMERS))
    put("finance/Budget.csv", "department,budget\n" + "".join(f"{label},{rng.randint(80, 900) * 1000}\n" for _, label, _ in DEPARTMENTS.values()))
    put("finance/Bank details.txt", "Label: confidential\nOperating account 00012345, sort code 00-00-00 (Example Bank)\n")
    put("hr/Salary review.csv", "employee,current,proposed\n" + "".join(f"{u.username},{(s := rng.randint(24, 60) * 1000)},{int(s * 1.04)}\n" for u in list(company.directory.users.values())[:40]))
    put("hr/Disciplinary/case 114.txt", "Label: restricted\nCase 114: repeated late arrival. Verbal warning issued.\n")
    put("it/Asset register.csv", "host,ip,role\n" + "".join(f"{h.name},{h.ip},{h.role}\n" for h in company.hosts.values()))
    put("support/Reply templates.txt", "Delay: We are sorry your delivery is late...\nDamage: Please send photographs within 7 days...\n")
    vfs.write("/srv/ftp/README.txt", f"{company.name} public files. Drop documents for our staff in /incoming.\n", save=False)
    vfs.write("/srv/ftp/rates/rate-card.csv", "zone,per_pallet\n" + "".join(f"{c},{rng.randint(38, 95)}\n" for c in CITIES), save=False)
    vfs.mkdir("/srv/ftp/incoming", "root", 0o777, save=False)


# -- databases -------------------------------------------------------------------
def _databases(company: "Company") -> None:
    vfs = company.hosts["db01"].vfs
    vfs.mkdir("/var/lib/postgresql/data", "postgres", 0o700, save=False)
    for name, build in (("customers", _customers_db), ("erp", _erp_db), ("hr", _hr_db)):
        db = sqlite3.connect(vfs.real(f"/var/lib/postgresql/data/{name}.db"))
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=OFF")
        build(company, db, rng_for(company, name))
        db.commit()
        db.close()


def _customers_db(company: "Company", db: sqlite3.Connection, rng: random.Random) -> None:
    db.executescript("""
        CREATE TABLE customers(id INTEGER PRIMARY KEY, name TEXT, contact TEXT, email TEXT, phone TEXT, city TEXT, account_manager TEXT, credit_limit INTEGER);
        CREATE TABLE portal_users(id INTEGER PRIMARY KEY, customer_id INTEGER, name TEXT, email TEXT UNIQUE, password_md5 TEXT, api_key TEXT, last_login TEXT);
        CREATE TABLE shipments(id INTEGER PRIMARY KEY, ref TEXT UNIQUE, customer_id INTEGER, origin TEXT, destination TEXT, weight_kg INTEGER, status TEXT, eta TEXT, declared_value INTEGER);
        CREATE TABLE quotes(id INTEGER PRIMARY KEY, customer_id INTEGER, origin TEXT, destination TEXT, weight_kg INTEGER, price INTEGER, created TEXT);
        CREATE TABLE contact_messages(id INTEGER PRIMARY KEY, name TEXT, email TEXT, message TEXT, created TEXT);""")
    sellers = [u.username for u in company.directory.users.values() if u.dept == "sales"]
    portal: dict[str, dict] = {}
    md5 = lambda text: hashlib.md5(text.encode()).hexdigest()
    for number, name in enumerate(CUSTOMERS, 1):
        contact, slug = f"{rng.choice(FIRST)} {rng.choice(LAST)}", name.split()[0].lower()
        email = f"{contact.split()[0].lower()}@{slug}.example"
        db.execute("INSERT INTO customers VALUES(?,?,?,?,?,?,?,?)", (number, name, contact, email, f"+44 1632 961{rng.randint(100, 999)}",
                   rng.choice(CITIES), rng.choice(sellers), rng.randint(5, 80) * 1000))
        password, key = make_password(rng), "bfk_" + rng.randbytes(12).hex()
        db.execute("INSERT INTO portal_users VALUES(?,?,?,?,?,?,?)", (number, number, contact, email, md5(password), key, None))
        portal[email] = {"password": password, "kind": "customer", "customer_id": number, "api_key": key}
    # A contractor tested the portal with their company address and their company password.
    tester = f"ext-dmercer@{company.domain}"
    db.execute("INSERT INTO portal_users VALUES(?,?,?,?,?,?,?)", (99, 1, "Dana Mercer (test)", tester, md5(CONTRACTOR_PASSWORD), "bfk_test", None))
    today = dt.date.today()
    for number in range(1, 401):
        origin, destination = rng.sample(CITIES, 2)
        db.execute("INSERT INTO shipments VALUES(?,?,?,?,?,?,?,?,?)", (number, f"BF-{100000 + number * 37}", rng.randint(1, len(CUSTOMERS)), origin, destination,
                   rng.randint(20, 9000), rng.choice(["booked", "collected", "in transit", "at depot", "out for delivery", "delivered"]),
                   (today + dt.timedelta(days=rng.randint(-10, 9))).isoformat(), rng.randint(1, 400) * 100))
    creds = json.loads((company.state / "credentials.json").read_text("utf-8"))
    creds.update(portal)
    company.credentials = creds
    (company.state / "credentials.json").write_text(json.dumps(creds, indent=1), "utf-8")


def _erp_db(company: "Company", db: sqlite3.Connection, rng: random.Random) -> None:
    db.executescript("""
        CREATE TABLE orders(id INTEGER PRIMARY KEY, customer TEXT, service TEXT, pallets INTEGER, status TEXT, created_by TEXT, created TEXT);
        CREATE TABLE inventory(id INTEGER PRIMARY KEY, sku TEXT, description TEXT, bay TEXT, quantity INTEGER);
        CREATE TABLE vehicles(id INTEGER PRIMARY KEY, plate TEXT, type TEXT, depot TEXT, status TEXT);
        CREATE TABLE suppliers(id INTEGER PRIMARY KEY, name TEXT, iban TEXT, contact TEXT);
        CREATE TABLE invoices(id INTEGER PRIMARY KEY, number TEXT, customer TEXT, amount INTEGER, status TEXT, due TEXT);
        CREATE TABLE payments(id INTEGER PRIMARY KEY, supplier TEXT, amount INTEGER, reference TEXT, status TEXT, created_by TEXT, approved_by TEXT, created TEXT);
        CREATE TABLE integration_settings(name TEXT PRIMARY KEY, value TEXT, note TEXT);""")
    staff = {d: [u.username for u in company.directory.users.values() if u.dept == d and u.kind == "employee"] for d in ("operations", "finance")}
    today = dt.date.today()
    day = lambda low, high: (today + dt.timedelta(days=rng.randint(low, high))).isoformat()
    for n in range(1, 161):
        db.execute("INSERT INTO orders VALUES(?,?,?,?,?,?,?)", (n, rng.choice(CUSTOMERS), rng.choice(["overnight", "standard", "cold chain"]),
                   rng.randint(1, 26), rng.choice(["new", "planned", "shipped", "closed"]), rng.choice(staff["operations"]), day(-60, 0)))
        db.execute("INSERT INTO invoices VALUES(?,?,?,?,?,?)", (n, f"INV-{20000 + n}", rng.choice(CUSTOMERS), rng.randint(2, 120) * 50,
                   rng.choice(["draft", "sent", "paid", "overdue"]), day(-30, 45)))
    for n in range(1, 91):
        db.execute("INSERT INTO inventory VALUES(?,?,?,?,?)", (n, f"SKU-{rng.randint(10000, 99999)}", rng.choice(["Pallet wrap", "Euro pallet", "Roll cage",
                   "Strapping", "Labels", "Corner boards", "Air pillows"]), f"{rng.choice('ABCD')}{rng.randint(1, 9)}", rng.randint(0, 900)))
    for n in range(1, 31):
        db.execute("INSERT INTO vehicles VALUES(?,?,?,?,?)", (n, f"BF{rng.randint(10, 74)} {''.join(rng.choices('ABCDEFGHJKLMNP', k=3))}",
                   rng.choice(["Van", "7.5t", "18t", "Artic"]), rng.choice(CITIES), rng.choice(["available", "on route", "in workshop"])))
    suppliers = ["Tyre & Tread Co", "Northern Fuels", "PalletWorks", "Dockside Automation", "Northlink IT", "Beacon Insurance"]
    for n, name in enumerate(suppliers, 1):
        db.execute("INSERT INTO suppliers VALUES(?,?,?,?)", (n, name, f"GB00EXMP{rng.randint(10**13, 10**14 - 1)}", f"accounts@{name.split()[0].lower()}.example"))
    for n in range(1, 41):
        done = n < 34
        db.execute("INSERT INTO payments VALUES(?,?,?,?,?,?,?,?)", (n, rng.choice(suppliers), rng.randint(3, 220) * 100, f"PAY-{5000 + n}",
                   "approved" if done else "pending", rng.choice(staff["finance"][1:]), staff["finance"][0] if done else None, day(-40, 0)))
    db.executemany("INSERT INTO integration_settings VALUES(?,?,?)", [
        ("carrier_edi_host", "edi.partner.example", "Orders feed"),
        ("report_schedule", "0 5 * * *", "Daily KPI report"),
        ("backup_target", "svc_backup@backup01", f"Key kept on jump01 in {BACKUP_KEY}"),
        ("backup_contents", "customers, erp, hr", "Written to /backup/nightly")])


def _hr_db(company: "Company", db: sqlite3.Connection, rng: random.Random) -> None:
    db.executescript("""
        CREATE TABLE employees(username TEXT PRIMARY KEY, name TEXT, department TEXT, title TEXT, manager TEXT, started TEXT, home_city TEXT, emergency_contact TEXT, status TEXT);
        CREATE TABLE payroll(username TEXT PRIMARY KEY, salary INTEGER, bank_account TEXT, tax_code TEXT, ni_number TEXT);
        CREATE TABLE leave_requests(id INTEGER PRIMARY KEY, username TEXT, first_day TEXT, last_day TEXT, reason TEXT, status TEXT, decided_by TEXT);""")
    today = dt.date.today()
    for user in company.directory.users.values():
        if user.kind != "employee":
            continue
        db.execute("INSERT INTO employees VALUES(?,?,?,?,?,?,?,?,?)", (user.username, user.name, user.dept, user.title, user.manager,
                   (today - dt.timedelta(days=rng.randint(200, 5000))).isoformat(), rng.choice(CITIES), f"+44 1632 962{rng.randint(100, 999)}", user.status))
        pay = rng.randint(24, 42) * 1000 + (22000 if "manager" in user.roles else 0)
        db.execute("INSERT INTO payroll VALUES(?,?,?,?,?)", (user.username, pay, f"000{rng.randint(10000, 99999)}", "1257L", f"QQ{rng.randint(100000, 999999)}C"))
        if rng.random() < 0.25 and user.manager:
            first = today + dt.timedelta(days=rng.randint(5, 80))
            db.execute("INSERT INTO leave_requests(username, first_day, last_day, reason, status) VALUES(?,?,?,?,?)",
                       (user.username, first.isoformat(), (first + dt.timedelta(days=rng.randint(1, 9))).isoformat(), "Annual leave", "pending"))
