"""The attack dashboard: every attack works when nobody is watching, and is detected and
stopped when the SIEM is."""
import json
import threading
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from dobermann.company.attacks import ATTACKS, Attacks
from dobermann.company.containment import Containment
from dobermann.siem.service import Service


def ask(co, path, body=None, **headers):
    data = None if body is None else json.dumps(body).encode()
    try:
        reply = urlopen(Request(co.company.console.url + path, data, {"Content-Type": "application/json", **headers}), timeout=20)
    except HTTPError as problem:
        reply = problem
    with reply:
        text = reply.read().decode()
        return reply.status, json.loads(text) if reply.headers.get_content_type() == "application/json" else text


def play(co, attacks, key, seconds=60):
    async def go():
        raid = attacks.start(key)
        await attacks.task
        return raid
    return co.run(go(), seconds)


@pytest.mark.parametrize("key", ATTACKS)
def test_every_attack_succeeds_unless_stopped(co, key):
    raid = play(co, Attacks(co.company, pace=0, watch=0), key)
    assert raid.state == "finished" and not raid.cut_off()
    assert [s["title"] for s in raid.steps if s["state"] != "done"] == (["Try to approve it"] if key == "payment-fraud" else [])
    if raid.victim:
        login = co.run(raid.at(co.company.directory.users[raid.victim].workstation).login("intra01", raid.victim))
        assert login, "a password changed by the attack is put back"


def test_cutting_off_is_real_and_reversible(co):
    company, user = co.company, co.user(dept="operations", index=3)
    held, ip = company.containment, co.ip(user.workstation)
    keys = [f"account:{user.username}", f"machine:{user.workstation}", "account:svc_report", "machine:db01", "account:nobody", "address:not an address", f"address:{co.outside(9)}"]
    cookie = co.web_login(ip, "intra01", user.username)

    async def cut():
        return held.cut(keys, 5)
    assert co.run(cut()) == [keys[0], keys[1], keys[-1]], "servers and service accounts stay up"
    try:
        assert not co.reachable(ip, "intra01", 443) and not co.reachable(co.outside(9), "web01", 80) and co.reachable(co.outside(10), "web01", 80)
        elsewhere = co.http(co.ip(co.user(dept="operations", index=4).workstation), "GET", "https://intra01/me", {"Cookie": cookie})
        assert elsewhere.status == 302, "the session has ended everywhere"
        assert Containment(company).held.keys() == held.held.keys(), "a restart lets nobody back in"
    finally:
        assert ask(co, "/api/restore", {})[1]["restored"]
    assert co.web_login(ip, "intra01", user.username) and co.reachable(co.outside(9), "web01", 80)


def test_the_page_only_answers_itself(co):
    status, page = ask(co, "/")
    assert status == 200 and "Dobermann" in page and "innerHTML" not in page
    for path in ("/api/attacks/start", "/api/restore", "/api/siem"):
        assert ask(co, path, {}, Origin="http://evil.example")[0] == 403
        assert ask(co, path, {}, **{"Content-Type": "text/plain"})[0] == 415
    assert ask(co, "/api/attacks/start", {"attack": "nothing"})[0] == 400


def test_the_siem_stops_attacks_while_they_run(co, tmp_path):
    service = Service(co.state, tmp_path, 0, interval=.3, say=lambda line: None)
    thread = threading.Thread(target=service.run, daemon=True)
    thread.start()
    attacks = co.company.console.attacks
    try:
        deadline = time.time() + 30
        while not (tmp_path / "siem.db").exists() or not attacks.report()["siem"]["connected"]:
            assert time.time() < deadline and not service.problem
            time.sleep(.2)
        time.sleep(4)                               # it works through what the other tests left behind
        co.company.containment.restore()
        attacks.pace, numbers = 2.5, set()
        for key in ("ransomware", "sql-injection", "payment-fraud"):
            raid = play(co, attacks, key)
            assert raid.state == "stopped", (key, raid.report())
            assert raid.steps[-1]["state"] == "planned" and raid.alarms[0]["cut"]
            numbers.add(raid.alarms[0]["incident"])
        assert len(numbers) == 3, "each attack is an incident of its own"
        assert ask(co, "/api/restore", {})[1]["restored"]
    finally:
        service.stopping.set()
        thread.join(25)
    assert not service.problem
