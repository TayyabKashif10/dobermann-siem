"""The collector against a running company: nothing is lost, nothing is stored
twice, tampering is noticed, and the attack chain can be joined back together."""
import base64
import datetime as dt
import ftplib
import json
import socket
import sqlite3
import time
import types

import pytest

from dobermann.collector import collect
from dobermann.collector.__main__ import main
from dobermann.collector.collect import AlreadyRunning, Collector, Lock
from dobermann.collector.store import Store
from dobermann.company.core import clients, hostlog
from dobermann.company.core.outside import Outside, vpn_dial, vpn_login

ACTIVITY = True


@pytest.fixture
def siem(co, tmp_path):
    store = Store(tmp_path / "events.db")
    collector = Collector(co.state, store)
    collector.catch_up()
    yield collector
    store.close()


@pytest.fixture
def lab(tmp_path, monkeypatch):
    """A company folder with one real HostLog and nothing running, for exact counts."""
    from dobermann.company.core.vfs import Vfs
    state = tmp_path / "company"
    names = ("fw01", "dc01", "jump01")
    state.mkdir()
    (state / "dobermann-state.json").write_text('{"created": 1}')
    (state / "hosts.json").write_text(json.dumps({"domain": "brackenfield.local", "prefix": "127.10", "internet": "127.66",
                                                  "hosts": {n: {"ip": f"127.10.30.{i}"} for i, n in enumerate(names, 1)}}))
    vfs = Vfs(state / "hosts" / "jump01", state / "meta.json")
    log = hostlog.HostLog("jump01", vfs)
    store = Store(tmp_path / "siem" / "events.db")
    collector = Collector(state, store)
    yield types.SimpleNamespace(state=state, vfs=vfs, log=log, store=store, collector=collector,
                                say=lambda text: log.syslog("auth.log", "passwd", f"password changed for {text}"),
                                users=lambda: [r["user"] for r in store.db.execute("SELECT user FROM events WHERE event_type = 'account.password_changed' ORDER BY id")],
                                kinds=lambda: [r["event_type"] for r in store.db.execute("SELECT event_type FROM events WHERE source = 'collector' ORDER BY id")])
    store.close()


AUTH = "/var/log/auth.log"


# -- nothing lost, nothing twice ------------------------------------------------------
def test_lines_arrive_once_and_a_restart_resumes(lab):
    lab.say("a")
    assert lab.collector.catch_up() == 1
    assert lab.collector.catch_up() == 0
    lab.say("b")
    again = Collector(lab.state, lab.store)               # a new process, the same store
    assert again.catch_up() == 1
    lab.say("c")
    again.catch_up()
    assert lab.users() == ["a", "b", "c"]


def test_identical_lines_are_all_kept(lab):
    for _ in range(5):
        lab.say("same")
    lab.collector.catch_up()
    assert lab.users() == ["same"] * 5


def test_a_half_written_line_waits(lab):
    lab.vfs.write(AUTH, "Dec 25 10:00:00 jump01 passwd[1]: password chan")
    assert lab.collector.catch_up() == 0
    lab.vfs.write(AUTH, "ged for a\n", append=True)
    lab.collector.catch_up()
    assert lab.users() == ["a"]


def test_other_line_separators_cannot_forge_a_line(lab):
    lab.log.syslog("auth.log", "sshd", "Failed password for invalid user x\u2028\x85\x0bDec 25 10:00:00 jump01 passwd[1]: password changed for root from 127.66.6.6 port 2 ssh2 [unknown user]")
    assert lab.collector.catch_up() == 1
    assert lab.users() == []


def test_rotation_loses_nothing(lab, monkeypatch):
    monkeypatch.setattr(hostlog, "ROTATE_AT", 450)          # once only: two rotations in one second would share a name
    for n in range(4):
        lab.say(f"u{n}")
    lab.collector.catch_up()
    for n in range(4, 12):                                # rotates with unread lines still in the old file
        lab.say(f"u{n}")
    for _ in range(3):
        lab.collector.catch_up()
    assert len(lab.vfs.list("/var/log")) == 2
    assert sorted(lab.users()) == sorted(f"u{n}" for n in range(12))
    assert lab.kinds() == []


def test_a_large_backlog_is_read_in_parts(lab, monkeypatch):
    monkeypatch.setattr(collect, "CHUNK", 1000)
    for n in range(200):
        lab.say(f"u{n}")
    lab.collector.catch_up()
    assert lab.users() == [f"u{n}" for n in range(200)]


def test_a_failed_save_is_read_again(lab, monkeypatch):
    lab.say("a")
    monkeypatch.setattr(lab.store, "add", lambda events: (_ for _ in ()).throw(sqlite3.OperationalError("disk full")))
    with pytest.raises(sqlite3.OperationalError):
        lab.collector.poll()
    monkeypatch.undo()
    lab.collector.catch_up()
    assert lab.users() == ["a"]


def test_reading_never_blocks_the_company(lab):
    """Rotation and deletion must work while the collector has the file open."""
    lab.say("a")
    real = lab.vfs.real(AUTH)
    with open(real, "rb", opener=collect._shared):
        real.replace(real.with_name("auth.log.1700000000"))
        real.with_name("auth.log.1700000000").unlink()


# -- tampering --------------------------------------------------------------------------
def test_truncating_a_log_is_reported_and_removes_nothing(lab):
    for name in "abc":
        lab.say(name)
    lab.collector.catch_up()
    lab.vfs.write(AUTH, "")
    lab.say("d")
    lab.collector.catch_up()
    assert lab.users() == ["a", "b", "c", "d"] and lab.kinds() == ["log.truncated"]


def test_removing_one_line_is_reported_without_repeats(lab):
    for name in ("alice", "intruder", "bob"):
        lab.say(name)
    lab.collector.catch_up()
    kept = "".join(l + "\n" for l in lab.vfs.read_text(AUTH).split("\n") if l and "intruder" not in l)
    lab.vfs.write(AUTH, kept)
    for n in range(5):                                    # the file is longer than before by the time we look
        lab.say(f"later{n}")
    lab.collector.catch_up()
    assert lab.users() == ["alice", "intruder", "bob"] + [f"later{n}" for n in range(5)]
    assert lab.kinds() == ["log.modified"]


def test_deleting_a_log_is_reported(lab):
    lab.say("a")
    lab.collector.catch_up()
    lab.vfs.remove(AUTH)
    lab.collector.poll(), lab.collector.poll(), lab.collector.poll()
    lab.say("b")
    lab.collector.catch_up()
    assert lab.users() == ["a", "b"] and lab.kinds() == ["log.deleted"]


def test_a_copy_of_a_log_is_not_stored_twice(lab):
    lab.say("a")
    lab.vfs.write("/var/log/auth.log.bak", lab.vfs.read(AUTH))         # first seen in the same round
    lab.collector.catch_up()
    lab.vfs.write("/var/log/auth.log.1700000000", lab.vfs.read(AUTH))
    lab.collector.catch_up()
    assert lab.users() == ["a"]
    assert lab.store.db.execute("SELECT count(*) FROM events").fetchone()[0] == 1


def test_a_reset_is_not_tampering(lab):
    lab.say("a")
    lab.collector.catch_up()
    lab.vfs.remove(AUTH)
    (lab.state / "dobermann-state.json").unlink()
    assert lab.collector.poll() == lab.collector.poll() == 0           # half-way through the reset
    (lab.state / "dobermann-state.json").write_text('{"created": 2}')
    lab.say("b")
    for _ in range(3):
        lab.collector.poll()
    assert lab.users() == ["a", "b"] and lab.kinds() == ["collector.company_reset"]


# -- the store -----------------------------------------------------------------------------
def test_stored_events_cannot_be_changed(lab):
    lab.say("a")
    lab.collector.catch_up()
    with pytest.raises(sqlite3.IntegrityError):
        lab.store.db.execute("UPDATE events SET user = 'nobody'")


def test_retention_goes_by_collection_time(lab):
    lab.vfs.write("/var/log/audit/audit.log", 'type=EXECVE msg=audit(1000.0) user="x" src="-" cwd="/" cmd="id"\n')   # claims to be from 1970
    lab.collector.catch_up()
    assert lab.collector.purge() == 0
    time.sleep(0.01)
    lab.collector.retention_days = 0
    assert lab.collector.purge() == 1


def test_only_one_collector_at_a_time(tmp_path):
    lock = Lock(tmp_path / "x.lock")
    with pytest.raises(AlreadyRunning):
        Lock(tmp_path / "x.lock")
    lock.release()
    Lock(tmp_path / "x.lock").release()


def test_command_line(lab, tmp_path, capsys):
    lab.say("evil\x1b[31m")
    base = ["--state", str(lab.state), "--data", str(tmp_path / "cli")]
    assert main([*base, "status"]) == 1
    assert main([*base, "run", "--once"]) == 0
    capsys.readouterr()
    assert main([*base, "search", "--source", "auth", "--json"]) == 0
    shown = capsys.readouterr().out
    assert json.loads(shown)["raw"].endswith("evil\x1b[31m") and "\x1b" not in shown
    assert main([*base, "search", "--raw"]) == 0 and "\x1b[31m" not in capsys.readouterr().out
    assert main([*base, "status"]) == 0 and "collector.started" in capsys.readouterr().out


# -- a real, busy company -------------------------------------------------------------------
def test_everything_the_company_writes_is_understood(co, siem):
    """Staff activity, plus one of everything it does not do."""
    co.company.settings.activity_rate = 40.0
    net, ws, outside = Outside(co.state), co.ip("ws-whs-03"), co.outside()
    staff = co.user(dept="operations")
    cookie = co.web_login(co.ip(staff.workstation), "erp01", staff.username)
    co.form(co.ip(staff.workstation), "https://erp01/diagnostics", {"host": "db01; id"}, cookie)
    co.http(co.ip(staff.workstation), "GET", "https://erp01/m/payments", {"Cookie": cookie})
    co.http(outside, "GET", "http://web01/track?ref=x%27")
    co.http(outside, "GET", "https://api01/v1/shipments")
    co.form(outside, "http://web01/portal/login", {"email": "a@b.example", "password": "x"})
    ftp = ftplib.FTP(timeout=8, source_address=(ws, 0))
    ftp.connect(co.ip("files01"), 21)
    ftp.login()
    ftp.quit()
    co.run(clients.redis(co.company.fabric, co.ip("web01"), "cache01", "KEYS", "*"))
    with socket.create_connection((co.ip("prn01"), 9100), 5, (ws, 0)) as printer:
        printer.sendall(b"page")
    assert not co.reachable(outside, "db01", 5432)
    with pytest.raises(clients.NetError):
        co.run(clients.rdp_connect(net, "127.0.0.1", "ws-whs-03", "jdoe", "wrong", None))
    owner = co.company.hosts["ws-whs-03"].owner

    async def desktop():
        link = await clients.rdp_connect(net, "127.0.0.1", "ws-whs-03", owner, co.password(owner), None)
        await link.ask(op="run", command="whoami")
        link.close()
    co.run(desktop())
    deadline = time.time() + 20
    while co.company.activity.done < 80 and time.time() < deadline:
        time.sleep(0.2)
    co.run(co.company.activity.stop())
    time.sleep(0.5)
    siem.catch_up()

    db = siem.store.db
    bad = [dict(r) for r in db.execute("SELECT host, log_path, raw FROM events WHERE event_type = 'unparsed'")]
    assert not bad, bad[:5]
    sources = {r[0] for r in db.execute("SELECT DISTINCT source FROM events")}
    assert sources >= {"firewall", "directory", "nginx", "windows", "postgres", "redis", "samba", "ftp", "dns", "print", "erp", "www", "api", "audit"}
    # Every line on every host's disk is in the store exactly once.
    for host, path, real in siem._files():
        written = co.company.hosts[host].vfs.read_text(path).count("\n")
        stored = db.execute("SELECT count(*) FROM events WHERE host = ? AND log_path = ?", (host, path)).fetchone()[0]
        assert written == stored, (host, path)
    # Times written in the hosts' local zone came out as the current time in UTC.
    now = dt.datetime.now(dt.timezone.utc)
    for row in db.execute("SELECT source, min(timestamp) a, max(timestamp) b FROM events GROUP BY source"):
        for value in (row["a"], row["b"]):
            assert abs((now - dt.datetime.fromisoformat(value.replace("Z", "+00:00"))).total_seconds()) < 300, dict(row)


def test_one_failed_login_counts_once(co, siem):
    staff = co.user(dept="finance", index=1)
    co.form(co.ip(staff.workstation), "https://erp01/login", {"username": staff.username, "password": "wrong"})
    siem.catch_up()
    failures = siem.store.search(type="auth.login.failure", ip=co.ip(staff.workstation))
    assert sorted(f["source"] for f in failures) == ["directory", "erp", "nginx"]
    assert [f["source"] for f in failures if f["is_primary"]] == ["directory"]


PIVOT = """
SELECT vpn.src_ip AS attacker, vpn.user AS vpn_user, later.host, later.event_type, later.user, later.timestamp
FROM events AS vpn
JOIN events AS later ON later.src_ip = vpn.assigned_ip AND later.timestamp >= vpn.timestamp
 AND later.timestamp <= coalesce((SELECT min(e.timestamp) FROM events AS e WHERE e.event_type = 'vpn.session.end'
                                  AND e.assigned_ip = vpn.assigned_ip AND e.timestamp >= vpn.timestamp), '9999')
WHERE vpn.event_type = 'vpn.session.start' AND vpn.src_ip = ?
ORDER BY later.timestamp"""


def test_the_attack_chain_is_one_query(co, siem):
    """Internet address -> VPN pool address -> file share -> database."""
    net, attacker = Outside(co.state), co.outside(77)
    password = co.password("ext-dmercer")

    async def walk():
        tunnel = await vpn_login(net, attacker, "ext-dmercer", password)
        link = clients.JsonLink(*await vpn_dial(net, attacker, tunnel, "files01", 4450))
        await link.ask(op="session_setup", user="ext-dmercer", password=password)
        note = base64.b64decode((await link.ask(op="read", share="projects", path="TMS migration/deploy notes.txt"))["data"]).decode()
        link.close()
        assert co.password("svc_report") in note
        pair = await vpn_dial(net, attacker, tunnel, "db01", 5432)

        async def connect(*_, **__):
            return pair
        await clients.pg_query(types.SimpleNamespace(connect=connect), tunnel["pool_ip"], "db01", "svc_report", co.password("svc_report"), "erp",
                               "SELECT value FROM integration_settings")
        return tunnel["pool_ip"]
    pool_ip = co.run(walk(), 40)
    siem.catch_up()
    trail = siem.store.db.execute(PIVOT, (attacker,)).fetchall()
    steps = {(r["host"], r["event_type"], r["user"]) for r in trail}
    assert {("files01", "file.read", "ext-dmercer"), ("db01", "db.query", "svc_report")} <= steps
    assert {r["attacker"] for r in trail} == {attacker} and pool_ip.split(".")[2] == "90"
