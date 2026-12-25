"""The SIEM: patterns across logs and time, incidents, restarts, feedback, and the exercise catalogue live."""
import json
import re
from datetime import datetime, timedelta, timezone

import numpy as np
import pytest

from dobermann.collector.store import Store
from dobermann.company.core.settings import PROJECT
from dobermann.company.exercises import SCENARIOS
from dobermann.siem.cases import FEATURES
from dobermann.siem.detector import Detector
from dobermann.siem.engine import Engine
from dobermann.siem.evaluate import evaluate
from dobermann.siem.knowledge import Knowledge
from dobermann.siem.metrics import area, equal_error
from dobermann.siem.model import FLOOR, Model
from dobermann.siem.train import load_baseline, set_limit

START = datetime(2026, 11, 3, 9, tzinfo=timezone.utc)


class Scene:
    """Writes events the way the collector stores them, with whatever time between them."""

    def __init__(self, co):
        self.co, self.know = co, Knowledge.load(co.state)
        self.detector = Detector(self.know, load_baseline(), Model.load())
        self.number = 0

    def event(self, kind, after=0.0, host="dc01", source="directory", outcome=None, details=None, **more):
        self.number += 1
        if more.get("src_ip"):
            seen = self.know.inventory
            ip = more["src_ip"]
            more.setdefault("src_zone", seen.zone(ip))
            more.setdefault("src_host", next((h for h, a in seen.ip_of.items() if a == ip), None))
        blank = dict.fromkeys(("user", "src_ip", "src_port", "src_host", "src_zone", "dest_ip", "dest_host", "dest_port", "dest_service", "assigned_ip", "reason", "log_path"))
        stamp = (START + timedelta(seconds=after)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
        return {**blank, "id": self.number, "timestamp": stamp, "host": host, "source": source, "event_type": kind, "outcome": outcome, "is_primary": 1, "details": details or {}, "raw": kind, **more}

    def failed(self, after, user, ip, service="webmail"):
        return self.event("auth.login.failure", after, outcome="failure", user=user, src_ip=ip, dest_host="mail01", dest_service=service, reason="wrong password")

    def entered(self, after, user, ip, service="webmail"):
        return self.event("auth.login.success", after, outcome="success", user=user, src_ip=ip, dest_host="mail01", dest_service=service)

    def worst(self, events):
        return max(self.detector.feed(events), key=lambda c: c.score, default=None)

    def desk(self, user):
        return self.co.ip(user.workstation)


@pytest.fixture
def scene(co):
    return Scene(co)


def kinds(case):
    return {h.signal.kind for h in case.held.values()}


def test_one_wrong_password_is_nothing_but_a_patient_guesser_is_caught(co, scene):
    victim = co.user(dept="sales")
    assert scene.worst([scene.failed(0, victim.username, scene.desk(victim)), scene.entered(20, victim.username, scene.desk(victim))]).score < .5
    slow = [scene.failed(3600 + n * 1500, victim.username, co.outside(9)) for n in range(14)]      # never two within 15 minutes
    case = scene.worst(slow)
    assert case.score > .5 and "slow-guessing" in kinds(case)


def test_guessing_spread_over_many_addresses_is_one_case(co, scene):
    people = [co.user(index=n).username for n in range(9)]
    case = scene.worst([scene.failed(n * 40, name, co.outside(20 + n)) for n, name in enumerate(people)])
    assert case.score > .5 and "distributed-guessing" in kinds(case)
    assert len([k for k in case.keys if k.startswith("ip:")]) >= 5


def test_the_trail_leads_through_the_vpn_back_to_the_internet_address(co, scene):
    user, outside, pool = co.user(dept="warehouse").username, co.outside(30), f"{co.settings.prefix}.50.9"
    lease = scene.event("vpn.session.start", 0, host="vpn01", source="vpn", user=user, src_ip=outside, assigned_ip=pool)
    read = scene.event("file.read", 400, host="files01", source="samba", outcome="success", user=user, src_ip=pool, src_zone="vpn", dest_host="files01", dest_service="smb",
                       details={"path": "public/Reference/Office relocation draft.txt"})
    case = scene.worst([lease, read])
    assert case.score > .75 and f"ip:{outside}" in case.keys and f"user:{user}" in case.keys


@pytest.mark.parametrize("login_first", [False, True])
def test_reset_and_takeover_are_joined_even_within_one_second(co, scene, login_first):
    helper, victim = co.user(role="helpdesk"), co.user(dept="finance")
    desk = scene.desk(helper)
    reset = scene.event("account.password_changed", 0, host="intra01", source="intranet", outcome="success", user=helper.username, src_ip=desk, details={"subject": victim.username})
    login = scene.entered(0 if login_first else 90, victim.username, desk)
    case = scene.worst([reset, login])
    assert case.score > .5 and "reset-and-enter" in kinds(case)
    assert {f"user:{helper.username}", f"user:{victim.username}"} <= case.keys


def test_passwords_do_not_reach_the_incident(co, scene):
    case = scene.worst([scene.event("app.diagnostics", 0, host="erp01", source="erp", user=co.user(dept="operations").username, details={"command": "ping -c 3 x; PGPASSWORD=Silver-Anchor-1 psql -h db01"})])
    assert case.score > .5
    assert not any("Silver-Anchor" in h.signal.title for h in case.held.values())


def test_metrics():
    assert equal_error([1, 2, 3, 4], [False, False, True, True])[0] == 0
    assert equal_error([1, 3, 2, 4], [False, False, True, True])[0] == .5
    assert area([1, 3, 2, 4], [False, False, True, True]) == .75


def sessions(rows, hostile=False):
    return [{"family": "made up", "hostile": hostile, "fit": rows, "rows": rows}]


def test_the_model_learns_from_normal_work_only():
    rows = np.random.default_rng(1).random((200, len(FEATURES)))
    rows[:, FLOOR] = 0
    model = Model.fit(sessions(rows))
    with pytest.raises(ValueError, match="made up"):
        Model.fit(sessions(rows) + sessions(rows, hostile=True))
    with pytest.raises(ValueError, match="made up"):
        set_limit(sessions(rows, hostile=True), np.ones(1))
    model.limit = float(np.quantile(model.distance(rows), .99))
    assert np.mean(model.risks(rows) >= .5) <= .02 and model.risks(rows + 5).min() > .9
    ordinary = rows[model.distance(rows).argmin()].copy()
    ordinary[FLOOR] = .8
    assert model.risk(ordinary) == .8 and model.risks(ordinary[None], floors=False)[0] < .5


def test_xgboost_is_gone():
    files = [PROJECT / "requirements.txt", *(PROJECT / "dobermann").rglob("*.py")]
    assert not [f for f in files if "xgboost" in f.read_text("utf-8").lower()]


# -- harmless work and the attack that looks like it ---------------------------------------------
def changes(scene, user, module, values):
    return [scene.event("app.record_updated", n * 20, host="erp01", source="erp", outcome="success", user=user.username, src_ip=scene.desk(user), details={"module": module, "record": n, "value": v}) for n, v in enumerate(values)]


def test_a_stocktake_is_not_tampering(co, scene):
    user = co.user(dept="warehouse")
    assert scene.worst(changes(scene, user, "inventory", [str(7 * n + 3) for n in range(20)])).score < .5
    assert scene.worst(changes(scene, co.user(dept="warehouse", index=1), "inventory", ["0"] * 20)).score > .5


def files(scene, user, *steps):
    return [scene.event(f"file.{verb}", n, host="files01", source="samba", outcome="success", user=user.username, src_ip=scene.desk(user), dest_host="files01", dest_service="smb", details={"path": path})
            for n, (verb, path) in enumerate(steps)]


def test_replacing_own_files_is_not_destroying_other_peoples(co, scene):
    names = [f"projects/Note {n}.txt" for n in range(8)]
    rewritten = [step for name in names for step in (("read", name), ("write", name), ("delete", name))]
    mine = scene.worst(files(scene, co.user(dept="sales"), *[("write", n) for n in names], *rewritten))
    theirs = scene.worst(files(scene, co.user(dept="sales", index=1), *rewritten))
    assert "read-then-replaced" not in kinds(mine) and "read-then-replaced" in kinds(theirs)
    assert mine.score < .5 < theirs.score


def test_borrowing_a_desk_is_not_using_an_account_of_another(co, scene):
    owner, colleague, stranger = co.user(dept="sales"), co.user(dept="sales", index=1), co.user(dept="hr")
    assert scene.worst([scene.entered(0, colleague.username, scene.desk(owner))]).score < .5
    assert scene.worst([scene.entered(9000, stranger.username, scene.desk(owner))]).score > .5


def test_the_mail_server_is_not_blamed_for_everybodys_mail(co, scene):
    relayed = [scene.event("mail.delivered", n, host="mail01", source="mail", outcome="success", src_ip=co.ip("mail01"), src_host="mail01", details={"from": f"a@{scene.know.domain}", "to": [f"p{n}@{scene.know.domain}"]}) for n in range(40)]
    assert not scene.detector.feed(relayed)


def test_the_kept_back_work_is_never_learned():
    from dobermann.siem.lab.routines import KEPT_BACK, ROUTINES
    from dobermann.siem.model import FOLDER
    measured = json.loads((FOLDER / "model.json").read_text("utf-8"))["measured"]
    assert KEPT_BACK <= set(ROUTINES) and set(measured["blind_kinds"]) == KEPT_BACK
    assert not KEPT_BACK & (set(measured["unknown_kinds"]) | set(measured["false_kinds"]))


# -- the live engine -----------------------------------------------------------------------
@pytest.fixture
def live(co, tmp_path):
    store = Store(tmp_path / "events.db")
    engines = []

    def start():
        engines.append(Engine(co.state, tmp_path))
        return engines[-1]
    yield store, start
    for engine in engines:
        engine.close()
    store.close()


def filed(store, events):
    store.add([{**{k: v for k, v in e.items() if k != "id"}, "collected_at": e["timestamp"]} for e in events])


def decoy(scene, after, user, path="public/Reference/Office relocation draft.txt"):
    return scene.event("file.read", after, host="files01", source="samba", outcome="success", user=user.username, src_ip=scene.desk(user), dest_host="files01", dest_service="smb", details={"path": path})


def test_restart_repeats_and_harmless_work(co, scene, live):
    store, start = live
    user = co.user(dept="warehouse")
    filed(store, [decoy(scene, 0, user)])
    engine = start()
    engine.catch_up()
    [first] = engine.incidents.list()
    assert first["category"] == "Decoy touched" and first["priority"] <= 2 and first["events"] == [1] and first["advice"]
    engine.close()

    engine = start()
    engine.catch_up()
    assert len(engine.incidents.list()) == 1, "a restart must not raise it twice"
    seen = engine.last_alert()
    filed(store, [decoy(scene, 60, user, "public/Holiday calendar.csv")])
    engine.catch_up()
    assert engine.last_alert() == seen, "ordinary work by the same person is not news"
    filed(store, [decoy(scene, 120, user)])
    engine.catch_up()
    [again] = engine.incidents.list()
    assert engine.last_alert() == seen + 1 and again["id"] == first["id"] and 3 in again["events"], "a repeat joins the open incident"

    engine.incidents.set_status(first["id"], "resolved")
    filed(store, [decoy(scene, 180, user)])
    engine.catch_up()
    assert sorted(i["status"] for i in engine.incidents.list()) == ["open", "resolved"], "after closing, a repeat is a new incident"


def test_a_false_positive_teaches(co, scene, live):
    store, start = live
    user = co.user(dept="warehouse")

    def refused(after):
        return scene.event("access.denied", after, host="erp01", source="erp", outcome="denied", user=user.username, src_ip=scene.desk(user), reason="role does not allow it", details={"action": "stocktake.view", "resource": "stocktake"})
    filed(store, [refused(0)])
    engine = start()
    engine.catch_up()
    [incident] = engine.incidents.list()
    engine.incidents.set_status(incident["id"], "false-positive")
    engine.catch_up()
    filed(store, [refused(9 * 86400)])
    engine.catch_up()
    assert len(engine.incidents.list()) == 1


def test_who_is_cut_off_and_let_back_in(co, scene, live):
    store, start = live
    user, victim, ip = co.user(dept="warehouse"), co.user(dept="sales").username, co.outside(77)
    keys = {f"account:{user.username}", f"machine:{user.workstation}"}
    filed(store, [decoy(scene, 0, user)] + [scene.failed(n, victim, ip) for n in range(8)])
    engine = start()
    engine.catch_up()
    book = engine.incidents
    orders = {o["incident"]: o for o in book.orders()}
    mine = next(n for n, o in orders.items() if set(o["keys"]) == keys)
    assert any(o["keys"] == [f"address:{ip}"] for o in orders.values()), "the attacked account is not punished"
    book.confirmed(book.orders(), {k for o in orders.values() for k in o["keys"]})
    assert not book.orders() and {r["state"] for r in book.responses(mine)} == {"cut"}

    book.restore(mine)
    [back] = book.orders()
    assert back["do"] == "restore" and set(back["keys"]) == keys
    book.confirmed([back], {f"address:{ip}"})
    refused = scene.event("network.connection.denied", 200, host="fw01", source="firewall", outcome="denied", src_ip=scene.desk(user), dest_host="files01", dest_port=4450, reason="cut off by the SIEM")
    filed(store, [refused])
    engine.catch_up()
    assert not book.orders(), "our own blocking is not evidence"
    filed(store, [decoy(scene, 300, user)])
    engine.catch_up()
    assert [o["do"] for o in book.orders()] == ["cut"], "doing it again is"
    book.confirmed(book.orders(), {f"address:{ip}", *keys})
    book.set_status(mine, "false-positive")
    assert [o["do"] for o in book.orders()] == ["restore"]
    assert [h["what"] for h in book.history(mine)].count("cut-off") == 2


def test_clearing_starts_afresh(co, scene, live, tmp_path):
    import asyncio
    import aiohttp
    from dobermann.siem.web import Page
    store, start = live
    user = co.user(dept="warehouse")
    keys = {f"account:{user.username}", f"machine:{user.workstation}"}
    filed(store, [decoy(scene, 0, user)])
    store.set_meta("place", "kept")
    engine = start()
    engine.catch_up()
    book = engine.incidents
    [first] = book.list()
    book.confirmed(book.orders(), keys)

    async def press(answering):
        page = Page(tmp_path, 18992, co.state)
        await page.start()
        try:
            async with aiohttp.ClientSession("http://127.0.0.1:18992") as web:
                async with web.post("/api/clear", data="x") as reply:
                    assert reply.status == 415 and not book.meta("clear")
                asked = asyncio.create_task(web.post("/api/clear", json={}))
                while not asked.done():
                    await asyncio.sleep(.05)
                    if answering:
                        engine.step()
                async with web.get("/api/overview") as reply:
                    return (await asked).status, await reply.json()
        finally:
            await page.stop()
    status, seen = asyncio.run(press(True))
    assert status == 200 and not seen["incidents"] and not seen["alerts"] and seen["events"] == {"stored": 0, "waiting": 0, "last": None}
    assert not store.db.execute("SELECT count(*) FROM events").fetchone()[0] and store.meta("place") == "kept"

    [back] = book.orders()
    assert back["do"] == "restore" and set(back["keys"]) == keys, "nobody stays locked out"
    book.confirmed([back], set())
    assert not book.orders() and not book.responses()

    engine.catch_up()
    assert not book.list(), "old lines are not looked at again"
    engine.close()
    engine = start()
    filed(store, [decoy(scene, 60, user)])
    engine.catch_up()
    [new] = engine.incidents.list()
    assert new["id"] > first["id"] and engine.incidents.orders()[0]["do"] == "cut"


def test_every_log_line_gets_a_category(co, scene, live):
    from dobermann.siem.views import CATEGORIES, Views
    store, start = live
    thief, forgetful, calm = co.user(dept="warehouse"), co.user(dept="sales").username, co.user(dept="hr")
    desk = scene.desk(co.user(dept="sales"))
    filed(store, [decoy(scene, 0, thief), *[scene.failed(n + 1, forgetful, desk) for n in range(4)], decoy(scene, 9, calm, "public/Holiday calendar.csv")])
    engine = start()
    views = Views(engine.incidents)
    waiting = views.log(store)
    assert waiting["analysed"] == 0 and not waiting["marks"] and not views.log(store, category="normal")["events"], "nobody has looked yet"
    engine.catch_up()

    def ids(**asked):
        return [e["id"] for e in views.log(store, **asked)["events"]]
    seen = views.log(store)
    assert seen["marks"]["1"][0] == "severe" and "decoy" in seen["marks"]["1"][1]
    assert {seen["marks"][str(n)][0] for n in (2, 3, 4, 5)} == {"unusual"} and "6" not in seen["marks"]
    assert seen["counts"] == {"severe": 1, "suspicious": 0, "unusual": 4, "normal": 1}
    assert ids(category="severe") == [1] and ids(category="unusual") == [5, 4, 3, 2] and ids(category="normal") == [6]
    assert ids(category="unusual", limit=2) == [5, 4] and ids(category="unusual", before=4) == [3, 2]
    assert sorted(e for c in CATEGORIES for e in ids(category=c)) == [1, 2, 3, 4, 5, 6]

    engine.incidents.set_status(1, "false-positive")
    assert ids(category="normal") == [6, 1] and not ids(category="severe"), "the analyst said it was nothing"


# -- the catalogue, played live with staff at work ------------------------------------------------
def test_every_scenario_of_the_catalogue():
    result = evaluate(rounds=1, number=38, say=lambda r: None)
    wrong = {name: runs for name, runs in result["table"].items() if any(r["raised"] != r["expected"] for r in runs)}
    assert set(result["table"]) == set(SCENARIOS)
    assert not wrong, json.dumps(wrong, indent=1)


def test_the_page_only_answers_itself(tmp_path):
    import asyncio
    import aiohttp
    from dobermann.siem.incidents import Incidents
    from dobermann.siem.web import FILES, Page

    async def main():
        Incidents(tmp_path / "siem.db").close()
        page = Page(tmp_path, 18990)
        await page.start()
        try:
            async with aiohttp.ClientSession() as web:
                for path in (*FILES, "/api/overview"):
                    async with web.get(f"http://127.0.0.1:18990{path}") as reply:
                        assert reply.status == 200 and "default-src 'none'" in reply.headers["Content-Security-Policy"]
                        if path.endswith(".js"):
                            assert not re.search(r"innerHTML|insertAdjacentHTML|document\.write", await reply.text())
                for headers in ({"Host": "evil.example"}, {"Origin": "http://evil.example"}):
                    async with web.get("http://127.0.0.1:18990/api/overview", headers=headers) as reply:
                        assert reply.status == 403
                async with web.post("http://127.0.0.1:18990/api/incidents/7", json={"status": "resolved"}) as reply:
                    assert reply.status == 404
        finally:
            await page.stop()
    asyncio.run(main())


# -- the dashboard ---------------------------------------------------------------------------------
def test_the_dashboard_shows_what_is_affected_and_keeps_a_history(co, scene, live, tmp_path):
    import asyncio
    import aiohttp
    from dobermann.siem.web import Page
    store, start = live
    user = co.user(dept="warehouse")
    filed(store, [decoy(scene, 0, user)])
    engine = start()
    engine.catch_up()

    async def main():
        page = Page(tmp_path, 18991, co.state)
        await page.start()
        try:
            async with aiohttp.ClientSession("http://127.0.0.1:18991") as web:
                async def get(path):
                    async with web.get(path) as reply:
                        assert reply.status == 200, path
                        return await reply.json()
                found = await get("/api/incidents/1")
                [host] = found["affected"]["hosts"]
                assert (host["name"], host["role"], host["zone"], host["importance"], host["succeeded"]) == ("files01", "File shares", "servers", "high", 1)
                assert user.username in [a["name"] for a in found["affected"]["accounts"]] and user.workstation in [o["name"] for o in found["affected"]["origins"]]
                assert any("files01" in why for why in found["why"]) and found["evidence"][0]["id"] == 1
                overview = await get("/api/overview")
                assert overview["active"] == 1 and overview["affected"]["hosts"][0]["incidents"] == [1]
                assert list((await get("/api/events"))["links"]) == ["1"]

                for body in ({"status": "investigating", "note": "calling them"}, {"status": "investigating", "note": "calling them"}, {"status": "resolved"}):
                    async with web.post("/api/incidents/1", json=body) as reply:
                        assert reply.status == 200
                found = await get("/api/incidents/1")
                assert [(h["by"], h["what"], h["text"]) for h in found["history"][1:]] == [("analyst", "investigating", "calling them"), ("analyst", "resolved", "")], "saying it twice is not news"
                assert found["note"] == "calling them" and (await get("/api/overview"))["active"] == 0
                for wrong in ("/api/events?after=x", "/api/events?before=-1", "/api/activity?range=9y"):
                    async with web.get(wrong) as reply:
                        assert reply.status == 400
        finally:
            await page.stop()
    asyncio.run(main())


def test_the_live_log_misses_nothing_and_filters(co, scene, tmp_path):
    from dobermann.siem.incidents import Incidents
    from dobermann.siem.views import Views
    store, incidents = Store(tmp_path / "events.db"), Incidents(tmp_path / "siem.db")
    views, user = Views(incidents), co.user(dept="sales").username
    try:
        assert views.log(None)["events"] == [] and views.log(store)["more"] is False
        filed(store, [scene.failed(n, user, co.outside(9)) if n % 3 else scene.entered(n, user, co.outside(9)) for n in range(30)])
        first = views.log(store, limit=10)
        assert [e["id"] for e in first["events"]] == list(range(30, 20, -1)) and first["more"]
        back = views.log(store, before=first["searched_to"], limit=30)
        assert [e["id"] for e in back["events"]] == list(range(20, 0, -1)) and not back["more"]

        seen, at = [], 5                                        # following in small steps
        while (part := views.log(store, after=at, limit=7))["events"]:
            seen += [e["id"] for e in reversed(part["events"])]
            at = part["newest"]
        assert seen == list(range(6, 31)) and at == 30
        assert views.log(store, after=99)["reset"], "the store was started afresh"

        assert len(views.log(store, outcome="refused")["events"]) == 20 and len(views.log(store, outcome="worked", place=co.outside(9))["events"]) == 10
        assert len(views.log(store, type="auth.login.s*", user=user.upper())["events"]) == 10 and not views.log(store, text="nothing like it")["events"]
        assert not views.log(store, place="x' OR 1=1 --")["events"]
    finally:
        store.close()
        incidents.close()
