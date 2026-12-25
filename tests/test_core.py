"""Network, firewall, virtual disks and the hardened event loop."""
import json
import re
import socket
import struct
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from dobermann.company.core.fabric import NetError
from dobermann.company.core.settings import PACKAGE, Settings, require_loopback
from dobermann.company.core.vfs import VfsError


def test_same_company_every_time(co):
    users = co.company.directory.users
    staff = [u for u in users.values() if u.kind == "employee" and u.status == "active"]
    assert len(staff) == 120 and len({u.dept for u in staff}) == 7
    assert len([h for h in co.company.hosts if h.startswith("ws-")]) == 120
    assert {"ext-dmercer", "svc_report", "rpemberton"} <= set(users)


def test_every_service_listens(co):
    missing = [(h.name, s.name) for h in co.company.hosts.values() for s in h.services.values() if not s.running]
    assert not missing


# (source place, host, port, allowed): one allowed and one denied source per service.
FIREWALL = [
    ("internet", "web01", 80, True), ("internet", "web01", 443, True), ("internet", "web01", 22, False),
    ("internet", "api01", 443, True), ("internet", "api01", 22, False),
    ("internet", "vpn01", 443, True), ("internet", "vpn01", 1080, True), ("internet", "vpn01", 22, False),
    ("internet", "mail01", 25, True), ("internet", "mail01", 443, True), ("internet", "mail01", 22, False),
    ("ws", "dc01", 389, True), ("internet", "dc01", 389, False), ("jump01", "dc01", 22, True), ("ws", "dc01", 22, False),
    ("erp01", "db01", 5432, True), ("web01", "db01", 5432, True), ("internet", "db01", 5432, False), ("mail01", "db01", 5432, False),
    ("ws", "files01", 21, True), ("ws", "files01", 4450, True), ("internet", "files01", 21, False), ("web01", "files01", 4450, False),
    ("ws", "intra01", 80, True), ("ws", "intra01", 443, True), ("internet", "intra01", 443, False),
    ("ws", "erp01", 443, True), ("web01", "erp01", 443, False),
    ("web01", "cache01", 6379, True), ("ws", "cache01", 6379, False), ("internet", "cache01", 6379, False),
    ("jump01", "backup01", 22, True), ("ws", "backup01", 22, False),
    ("ws", "rdgw01", 443, True), ("internet", "rdgw01", 443, False), ("jump01", "rdgw01", 3389, True), ("ws", "rdgw01", 3389, False),
    ("ws", "jump01", 22, True), ("internet", "jump01", 22, False),
    ("jump01", "fw01", 443, True), ("jump01", "fw01", 23, True), ("ws", "fw01", 443, False), ("ws", "fw01", 23, False),
    ("jump01", "sw01", 23, True), ("erp01", "sw01", 23, True), ("ws", "sw01", 23, False),
    ("ws", "prn01", 9100, True), ("ws", "prn01", 80, True), ("internet", "prn01", 9100, False),
    ("rdgw01", "ws-fin-01", 3389, True), ("ws", "ws-fin-01", 3389, False), ("internet", "ws-fin-01", 3389, False),
]


@pytest.fixture(scope="module")
def probed(co):
    """Try every row over real sockets, a few at a time."""
    def probe(row):
        place, host, port, _ = row
        src = co.outside() if place == "internet" else co.ip("ws-sal-02" if place == "ws" else place)
        return co.reachable(src, host, port)
    with ThreadPoolExecutor(8) as pool:
        return dict(zip(FIREWALL, pool.map(probe, FIREWALL)))


@pytest.mark.parametrize("row", FIREWALL, ids=lambda r: f"{r[0]}-{r[1]}-{r[2]}")
def test_firewall(probed, row):
    assert probed[row] is row[3]


def test_firewall_table_covers_every_service(co):
    offered = {(h.name, p) for h in co.company.hosts.values() if not h.name.startswith("ws-") for s in h.services.values() for p in s.ports if s.name != "dns"}
    tested_both = {}
    for _, host, port, allowed in FIREWALL:
        tested_both.setdefault((host, port), set()).add(allowed)
    ssh_only_from_jump = {(h, 22) for h in co.company.hosts}
    assert offered - set(tested_both) <= ssh_only_from_jump | {("erp01", 80), ("mail01", 80)}


def test_firewall_writes_its_log(co):
    co.reachable(co.outside(77), "db01", 5432)
    assert re.search(rf"DROP IN=internet OUT=servers SRC={re.escape(co.outside(77))} .*DPT=5432", co.log("fw01", "firewall.log"))


def test_pivot_never_reaches_this_pc(co):
    """Windows' own RPC, SMB and MySQL answer on 127.x too; the company must not dial them."""
    for port in (135, 445, 3306, 8900, 49664):
        with pytest.raises(NetError):
            co.run(co.company.fabric.connect(co.ip("jump01"), "db01", port))
    for target in ("127.0.0.1", "localhost", "8.8.8.8", "example.com"):
        with pytest.raises(NetError):
            co.run(co.company.fabric.connect(co.ip("jump01"), target, 80))


def test_only_loopback_addresses(co):
    for ip in ("0.0.0.0", "192.168.1.4", "10.0.0.1"):
        with pytest.raises(ValueError):
            require_loopback(ip)
    with pytest.raises(ValueError):
        Settings(prefix="10.10")
    assert all(ip.startswith("127.") for ip in co.company.fabric.name_of)


def test_company_code_never_runs_programs():
    forbidden = re.compile(r"\bsubprocess\b|os\.(system|popen|exec\w*|spawn\w*)|\beval\(|(?<![\w.])exec\(|pickle|shell\s*=\s*True")
    bad = [f"{p.name}:{n}" for p in PACKAGE.rglob("*.py") for n, line in enumerate(p.read_text("utf-8").splitlines(), 1) if forbidden.search(line)]
    assert not bad


def test_virtual_disk_cannot_be_escaped(co):
    vfs, windows = co.company.hosts["web01"].vfs, co.company.hosts["ws-fin-01"].vfs
    assert vfs.real("/../../../../etc/passwd") == vfs.root / "etc" / "passwd"
    for path in ("/tmp/C:evil", "/tmp/a\\..\\..\\b", "/tmp/nul", "/tmp/x:stream", "/tmp/dots..."):
        with pytest.raises(VfsError):
            vfs.write(path, "x")
    for path in ("C:\\..\\..\\..\\x.txt", "\\..\\..\\x.txt", "D:\\..\\C\\x.txt"):
        assert windows.real(windows.norm(path)).is_relative_to(windows.root)


def test_listeners_survive_a_reset_storm(co):
    """The stock Windows loop loses its listeners here; see core/eventloop.py."""
    targets = [("web01", 80), ("db01", 5432), ("cache01", 6379), ("files01", 4450), ("jump01", 22)]

    def storm() -> None:
        for _ in range(150):
            for host, port in targets:
                sock = socket.socket()
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("hh", 1, 0))
                sock.setblocking(False)
                try:
                    sock.connect((co.ip(host), port))
                except OSError:
                    pass
                sock.close()
    threads = [threading.Thread(target=storm) for _ in range(3)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    time.sleep(0.5)
    assert all(co.reachable("127.0.0.1", host, port) for host, port in targets)


def test_stopping_a_host_closes_it_and_starting_brings_it_back(co):
    ip = co.ip("ws-fin-01")
    assert co.reachable(ip, "prn01", 9100)
    co.run(co.company.stop_host("prn01"))
    assert not co.reachable(ip, "prn01", 9100)
    co.run(co.company.start_host("prn01"))
    assert co.reachable(ip, "prn01", 9100)


def test_address_book(co):
    book = json.loads((co.state / "hosts.json").read_text())
    assert book["hosts"]["db01"]["ip"] == co.ip("db01") and 5432 in book["hosts"]["db01"]["ports"]


def test_every_host_has_its_own_address(co):
    ips = [h.ip for h in co.company.hosts.values()]
    assert len(ips) == len(set(ips))
    assert co.ip("jump01").endswith(".30.10") and co.ip("dc01").endswith(".20.10")
