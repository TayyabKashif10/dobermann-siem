"""Directory, DNS, databases and cache, driven by independent clients."""
import socket
import time

import ldap3
import psycopg
import psycopg2
import pytest
from dnslib import DNSRecord


# -- LDAP ----------------------------------------------------------------------------
def ldap(co, user="", password="", src=None):
    server = ldap3.Server(co.ip("dc01"), get_info=ldap3.NONE)
    return ldap3.Connection(server, user or None, password or None, source_address=src or co.ip("ws-it-02"), receive_timeout=8)


def test_ldap_search(co):
    user = co.user(dept="it")
    link = ldap(co, f"uid={user.username},ou=People,dc=brackenfield,dc=local", co.password(user.username))
    assert link.bind()
    assert link.search("dc=brackenfield,dc=local", "(&(objectClass=person)(departmentNumber=finance)(!(accountStatus=disabled)))", attributes=["uid", "mail", "memberOf"])
    assert len(link.entries) == 13                                 # 12 staff and the leaver nobody disabled
    assert link.search("ou=People,dc=brackenfield,dc=local", "(uid=ext-*mer*)", attributes=["*"]) and str(link.entries[0].cn) == "Dana Mercer"
    assert link.search("ou=Computers,dc=brackenfield,dc=local", "(cn=db01)", attributes=["ipHostNumber"])
    assert not link.search("ou=People,dc=brackenfield,dc=local", "(uid=nobody)")
    assert not link.delete(f"uid={user.username},ou=People,dc=brackenfield,dc=local")


def test_ldap_refuses_strangers(co):
    assert not ldap(co, "uid=nobody,ou=People,dc=brackenfield,dc=local", "x").bind()
    anonymous = ldap(co)
    assert anonymous.bind() and not anonymous.search("dc=brackenfield,dc=local", "(uid=*)")
    assert 'BIND dn="uid=nobody' in co.log("dc01", "directory.log")


# -- DNS -----------------------------------------------------------------------------
def dns(co, name, kind="A", src=None):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(2)
        sock.bind((src or co.ip("ws-it-02"), 0))
        sock.sendto(DNSRecord.question(name, kind).pack(), (co.ip("dc01"), 53))
        return DNSRecord.parse(sock.recv(4096))


def test_dns(co):
    assert str(dns(co, "db01.brackenfield.local").rr[0].rdata) == co.ip("db01")
    assert str(dns(co, "www.brackenfield.local").rr[0].rdata) == co.ip("web01")
    assert "mail01" in str(dns(co, "brackenfield.local", "MX").rr[0].rdata)
    reverse = ".".join(reversed(co.ip("db01").split("."))) + ".in-addr.arpa"
    assert "db01" in str(dns(co, reverse, "PTR").rr[0].rdata)
    assert dns(co, "nothing.brackenfield.local").header.rcode == 3
    assert dns(co, "example.com").header.rcode == 5
    with pytest.raises(TimeoutError):
        dns(co, "db01.brackenfield.local", src=co.outside())


def test_dns_survives_rude_clients(co):
    for _ in range(30):                                             # ask, then vanish before the answer
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.sendto(DNSRecord.question("db01.brackenfield.local").pack(), (co.ip("dc01"), 53))
            sock.sendto(b"\x00garbage", (co.ip("dc01"), 53))
    assert dns(co, "db01.brackenfield.local").rr


# -- PostgreSQL -------------------------------------------------------------------------
def pg(co, user, database, driver=psycopg2, password=None):
    return driver.connect(host=co.ip("db01"), user=user, password=password or co.password(user), dbname=database, connect_timeout=8)


@pytest.mark.parametrize("driver", [psycopg2, psycopg])
def test_postgres_with_two_real_drivers(co, driver):
    with pg(co, "svc_erp", "erp", driver) as db, db.cursor() as cursor:
        cursor.execute("SELECT count(*) FROM orders WHERE pallets > %s AND customer <> %s", (0, "O'Brien; DROP TABLE orders"))
        assert int(cursor.fetchone()[0]) >= 160
        cursor.execute("INSERT INTO orders(customer, service, pallets, status, created_by, created) VALUES(%s, 'standard', %s, 'new', 'test', '2026-01-01')", (f"Test {driver.__name__}", 3))
        cursor.execute("SELECT pallets FROM orders WHERE customer = %s", (f"Test {driver.__name__}",))
        assert int(cursor.fetchone()[0]) == 3
        db.commit()
    with pg(co, "svc_erp", "erp", driver) as db, db.cursor() as cursor:
        cursor.execute("SELECT version(), current_user, now() IS NOT NULL")
        assert "PostgreSQL 15" in cursor.fetchone()[0]
        cursor.execute("SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'")
        assert ("payments",) in cursor.fetchall()
        cursor.execute("UPDATE orders SET pallets = 9 WHERE customer = %s", (f"Test {driver.__name__}",))
        db.rollback()
        cursor.execute("SELECT pallets FROM orders WHERE customer = %s", (f"Test {driver.__name__}",))
        assert int(cursor.fetchone()[0]) == 3


def test_postgres_errors_keep_the_connection(co):
    db = pg(co, "svc_erp", "erp")
    db.autocommit = True
    cursor = db.cursor()
    for text, code in (("SELEC 1", "42601"), ("SELECT * FROM nowhere", "42P01"), ("SELECT nope FROM orders", "42703"), ("SELECT * FROM integration_settings WHERE", "42601")):
        with pytest.raises(psycopg2.Error) as caught:
            cursor.execute(text)
        assert caught.value.pgcode == code
    cursor.execute("SELECT 1")
    assert int(cursor.fetchone()[0]) == 1
    db.close()


def test_postgres_logins(co):
    for user, database, password in (("svc_erp", "erp", "wrong"), ("nobody", "erp", "x"), ("svc_erp", "hr", None), (co.user(dept="it", role="helpdesk").username, "erp", None)):
        with pytest.raises(psycopg2.OperationalError):
            pg(co, user, database, password=password)
    assert "FATAL:  password authentication failed" in co.log("db01", "postgresql/postgresql.log")


def denied(co, user, database, text):
    db = pg(co, user, database)
    db.autocommit = True
    try:
        db.cursor().execute(text)
        return False
    except psycopg2.Error as problem:
        return problem.pgcode == "42501"
    finally:
        db.close()


def test_postgres_follows_roles_table_by_table(co):
    finance, warehouse, hr = co.user(dept="finance").username, co.user(dept="warehouse", index=1).username, co.user(dept="hr").username
    assert not denied(co, finance, "erp", "SELECT * FROM payments")
    assert denied(co, finance, "erp", "SELECT * FROM integration_settings")
    assert denied(co, finance, "erp", "DELETE FROM payments")
    assert denied(co, finance, "erp", "SELECT name FROM suppliers UNION SELECT value FROM integration_settings")
    assert denied(co, finance, "erp", "SELECT (SELECT value FROM integration_settings LIMIT 1)")
    assert denied(co, warehouse, "erp", "SELECT * FROM payments")
    assert not denied(co, warehouse, "erp", "SELECT * FROM inventory")
    assert not denied(co, hr, "hr", "SELECT * FROM payroll")
    assert denied(co, "svc_erp", "erp", "UPDATE integration_settings SET value = 'x'")
    assert denied(co, "svc_erp", "erp", "DROP TABLE orders")


def test_dba_needs_a_code_and_never_sees_pay(co):
    dba = co.user(role="dba", kind="admin").username
    with pytest.raises(psycopg2.OperationalError):
        pg(co, dba, "hr")
    db = pg(co, dba, "hr", password=co.password(dba) + co.code(dba))
    db.autocommit = True
    cursor = db.cursor()
    cursor.execute("SELECT count(*) FROM employees")
    cursor.execute("CREATE TABLE scratch(x INTEGER)")
    cursor.execute("DROP TABLE scratch")
    with pytest.raises(psycopg2.Error) as caught:
        cursor.execute("SELECT salary FROM payroll")
    assert caught.value.pgcode == "42501"
    db.close()


def test_sql_cannot_touch_this_pc(co, tmp_path):
    target = str(tmp_path / "escape.db").replace("\\", "/")
    dba = co.user(role="dba", kind="admin").username
    db = pg(co, dba, "erp", password=co.password(dba) + co.code(dba))
    db.autocommit = True
    cursor = db.cursor()
    for text in (f"ATTACH DATABASE '{target}' AS x", f"VACUUM INTO '{target}'", "VACUUM", "SELECT load_extension('x')", "PRAGMA journal_mode=DELETE",
                 "PRAGMA writable_schema=1", f"SELECT writefile('{target}', 'x')", "CREATE VIRTUAL TABLE t USING fts5(x)"):
        with pytest.raises(psycopg2.Error):
            cursor.execute(text)
    db.close()
    assert not (tmp_path / "escape.db").exists()


def test_runaway_query_is_stopped_and_others_keep_working(co):
    db = pg(co, "svc_erp", "erp")
    db.autocommit = True
    import threading
    outcome = []

    def run():
        try:
            db.cursor().execute("WITH RECURSIVE r(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM r) SELECT count(*) FROM r")
        except psycopg2.Error as problem:
            outcome.append(problem.pgcode)
    thread = threading.Thread(target=run)
    thread.start()
    started = time.time()
    assert co.http(co.outside(), "GET", "http://web01/").status == 200 and time.time() - started < 3
    thread.join(20)
    assert outcome == ["57014"]


# -- Redis ---------------------------------------------------------------------------
def test_redis_protocol(co):
    with co.tcp(co.ip("web01"), "cache01", 6379) as sock:
        def say(text):
            sock.sendall(text)
            time.sleep(0.1)
            return sock.recv(65536)
        assert say(b"PING\r\n") == b"+PONG\r\n"
        assert say(b"*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$5\r\nhello\r\n") == b"+OK\r\n"
        assert say(b"*2\r\n$3\r\nGET\r\n$1\r\nk\r\n") == b"$5\r\nhello\r\n"
        assert say(b"KEYS *\r\n").startswith(b"*") and say(b"GET none\r\n") == b"$-1\r\n"
        assert say(b"NOPE\r\n").startswith(b"-ERR") and say(b"SET\r\n").startswith(b"-ERR")
        assert say(b"DEL k\r\n") == b":1\r\n"
    assert '"SET" "k" "hello"' in co.log("cache01", "redis/redis.log")
