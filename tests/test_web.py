"""Web applications, the API, the VPN and the browser desktop's channel."""
import asyncio
import json
import re
import ssl
import subprocess
import shutil
import urllib.request

import aiohttp
import pytest

from dobermann.company.core.outside import Outside, vpn_dial, vpn_login


def get(co, src, url, cookie=""):
    return co.http(src, "GET", url, {"Cookie": cookie} if cookie else {})


def test_certificates_verify_against_the_company_ca(co):
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=co.tls()))
    assert b"Pallets across the north" in opener.open(f"https://{co.ip('web01')}/", timeout=8).read()


def test_curl_reaches_the_site(co):
    if not shutil.which("curl"):
        pytest.skip("no curl on this PC")
    done = subprocess.run(["curl", "-sk", "--interface", co.outside(), "-w", "%{http_code}", f"https://{co.ip('web01')}/track?ref=BF-100037"], capture_output=True, text=True, timeout=20)
    assert done.stdout.endswith("200") and "BF-100037" in done.stdout
    assert f'{co.outside()} - - [' in co.log("web01", "nginx/access.log")


def test_every_public_page_renders(co):
    for path in ("/", "/services", "/track", "/track?ref=BF-100037", "/track?ref=none", "/contact", "/portal/login", "/robots.txt"):
        assert get(co, co.outside(), "http://web01" + path).status == 200
    assert get(co, co.outside(), "http://web01/nope").status == 404
    assert get(co, co.outside(), "http://web01/portal").status == 302


def test_contact_form_becomes_mail(co):
    reply = co.form(co.outside(), "http://web01/contact", {"name": "Ana", "email": "ana@shop.example", "message": "Where is my <b>pallet</b>?"})
    assert "has your message" in reply.text
    cookie = co.web_login(co.outside(), "mail01", co.user(dept="support").username)
    inbox = get(co, co.outside(), "https://mail01/", cookie).text
    link = re.search(r'href="(/m/\d+)">Website message from Ana', inbox)[1]
    assert "&lt;b&gt;pallet" in get(co, co.outside(), "https://mail01" + link, cookie).text


def customer(co, index=0):
    return [(k, v) for k, v in co.company.credentials.items() if v["kind"] == "customer"][index]


def test_customer_portal(co):
    email, record = customer(co)
    assert co.form(co.outside(), "http://web01/portal/login", {"email": email, "password": "nope"}).status == 401
    reply = co.form(co.outside(), "http://web01/portal/login", {"email": email, "password": record["password"]})
    cookie = "portal=" + reply.cookies()["portal"]
    assert reply.status == 302 and "Account manager" in get(co, co.outside(), "http://web01/portal", cookie).text
    get(co, co.outside(), "http://web01/portal/logout", cookie)
    assert get(co, co.outside(), "http://web01/portal", cookie).status == 302


def test_api(co):
    email, record = customer(co, 1)
    call = lambda method, path, body=None, **headers: co.http(co.outside(), method, "https://api01" + path, headers, json.dumps(body).encode() if body is not None else b"")
    assert call("GET", "/v1/shipments").status == 401 and call("POST", "/v1/token", [1]).status == 400
    assert call("POST", "/v1/token", {"email": email, "password": "x"}).status == 401
    token = json.loads(call("POST", "/v1/token", {"email": email, "password": record["password"]}).text)["token"]
    mine = json.loads(call("GET", "/v1/shipments", Authorization=f"Bearer {token}").text)
    assert mine and {s["customer_id"] for s in mine} == {str(record["customer_id"])}
    made = call("POST", "/v1/shipments", {"origin": "Hull", "destination": "York", "weight_kg": 120}, **{"X-API-Key": record["api_key"]})
    assert made.status == 201 and "BF-" in made.text
    assert call("POST", "/v1/shipments", {"origin": "Hull"}, Authorization=f"Bearer {token}").status == 400
    assert call("POST", "/v1/quotes", {"origin": "Hull", "destination": "York", "weight_kg": 120}, Authorization=f"Bearer {token}").status == 201


PAGES = {"intra01": ["/", "/people", "/people?q=finance", "/policies", "/documents", "/me", "/password"], "erp01": ["/", "/diagnostics"], "mail01": ["/", "/compose"], "rdgw01": ["/"]}


@pytest.mark.parametrize("host", PAGES)
def test_staff_pages_render_and_need_login(co, host):
    user = co.user(dept="operations")
    src = co.ip(user.workstation)
    assert get(co, src, f"https://{host}/").header("Location") == "/login"
    assert co.form(src, f"https://{host}/login", {"username": user.username, "password": "bad"}).status == 401
    co.company.directory.unlock(user.username)
    cookie = co.web_login(src, host, user.username)
    for path in PAGES[host]:
        assert get(co, src, f"https://{host}{path}", cookie).status == 200, path
    get(co, src, f"https://{host}/logout", cookie)
    assert get(co, src, f"https://{host}/", cookie).status == 302


def test_leave_request_and_approval(co):
    user = co.user(dept="hr", index=1)
    src, base = co.ip(user.workstation), "https://intra01"
    mine, boss, other = (co.web_login(src, "intra01", name) for name in (user.username, user.manager, co.user(dept="sales", role="manager").username))
    co.form(src, base + "/leave", {"first": "2027-03-01", "last": "2027-03-05", "reason": "Trip"}, mine)
    assert "2027-03-01" in get(co, src, base + "/me", mine).text
    page = get(co, src, base + "/hr", boss).text
    number = re.search(r'2027-03-01.*?name="id" value="(\d+)"', page, re.S)[1]
    assert co.form(src, base + "/leave/decide", {"id": number, "decision": "approve"}, other).status == 403
    assert co.form(src, base + "/leave/decide", {"id": number, "decision": "approve"}, mine).status == 403
    assert co.form(src, base + "/leave/decide", {"id": number, "decision": "approve"}, boss).status == 302
    assert "approved" in get(co, src, base + "/me", mine).text


def test_erp_edits_reach_the_database(co):
    user = co.user(dept="warehouse", index=2)
    src = co.ip(user.workstation)
    cookie = co.web_login(src, "erp01", user.username)
    assert co.form(src, "https://erp01/m/inventory/update", {"id": 5, "value": 77}, cookie).status == 302
    import sqlite3
    db = sqlite3.connect(co.company.hosts["db01"].vfs.real("/var/lib/postgresql/data/erp.db"))
    assert db.execute("SELECT quantity FROM inventory WHERE id = 5").fetchone() == (77,)
    db.close()
    assert get(co, src, "https://erp01/m/inventory?q=it%27s%3F%25", cookie).status == 200
    assert co.form(src, "https://erp01/m/orders/update", {"id": 5, "value": "closed"}, cookie).status == 403
    assert co.ip("erp01") in co.log("db01", "postgresql/postgresql.log")


def test_vpn_gives_an_inside_address(co):
    user = co.user(dept="sales")
    net, src = Outside(co.state), co.outside()

    async def visit():
        tunnel = await vpn_login(net, src, user.username, co.password(user.username), co.code(user.username))
        reader, writer = await vpn_dial(net, src, tunnel, "intra01", 80)
        writer.write(b"GET /login HTTP/1.1\r\nHost: intra01\r\nConnection: close\r\n\r\n")
        page = await reader.read()
        for host, port in (("cache01", 6379), ("db01", 445), ("db01", 3306)):
            with pytest.raises(OSError):
                await vpn_dial(net, src, tunnel, host, port)
        return tunnel, page
    tunnel, page = co.run(visit())
    assert b"Log in to Intranet" in page and tunnel["pool_ip"].startswith(co.settings.prefix + ".90.")
    assert tunnel["pool_ip"] in co.log("intra01", "nginx/access.log")
    assert f"pool_ip={tunnel['pool_ip']}" in co.log("vpn01", "vpn.log")
    if shutil.which("curl"):
        done = subprocess.run(["curl", "-sk", "--proxy-user", f"{tunnel['user']}:{tunnel['key']}", "--socks5-hostname", tunnel["server"], "https://intra01.brackenfield.local/login"], capture_output=True, text=True, timeout=20)
        assert "Log in to Intranet" in done.stdout


def test_vpn_needs_a_code(co):
    user = co.user(dept="sales").username
    reply = co.form(co.outside(), "https://vpn01/login", {"username": user, "password": co.password(user)})
    assert reply.status == 401 and "authenticator" in reply.text


def test_firewall_admin_changes_the_live_network(co):
    admin, src = co.user(role="netadmin", kind="admin").username, co.ip("jump01")
    cookie = co.web_login(src, "fw01", admin, co.code(admin))
    assert "public website" in get(co, src, "https://fw01/", cookie).text
    assert co.reachable(co.outside(), "api01", 443)
    co.form(src, "https://fw01/rules", {"action": "deny", "src": "internet", "dst": "api01", "ports": "443", "note": "test"}, cookie)
    assert not co.reachable(co.outside(), "api01", 443)
    co.form(src, "https://fw01/rules", {"remove": "1"}, cookie)
    assert co.reachable(co.outside(), "api01", 443)
    co.form(src, "https://fw01/rules", {"action": "deny", "src": "mars", "dst": "api01", "ports": "443"}, cookie)
    assert co.company.fabric.rules[0].src == "any"
    assert "added deny internet api01 443" in co.log("fw01", "device.log")


def test_browser_desktop_channel(co):
    owner = co.user(dept="finance", index=1)
    src = co.ip(owner.workstation)
    cookie = co.web_login(src, "rdgw01", owner.username)
    assert owner.workstation in get(co, src, "https://rdgw01/", cookie).text
    assert get(co, src, f"https://rdgw01/desktop/{owner.workstation}", cookie).status == 200
    assert get(co, src, "https://rdgw01/desktop/ws-fin-01", cookie).status == 403

    async def use():
        off = ssl.create_default_context()
        off.check_hostname, off.verify_mode = False, ssl.CERT_NONE
        async with aiohttp.ClientSession(connector=aiohttp.TCPConnector(local_addr=(src, 0)), headers={"Cookie": cookie}) as http:
            async with http.ws_connect(f"https://{co.ip('rdgw01')}/ws/{owner.workstation}", ssl=off) as ws:
                hello = await ws.receive_json(timeout=8)
                await ws.send_json({"id": 1, "op": "run", "command": "hostname"})
                return hello, await ws.receive_json(timeout=8)
    hello, answer = co.run(use())
    assert hello["ok"] and answer["out"] == owner.workstation + "\n"
