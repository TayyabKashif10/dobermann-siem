"""RBAC and the written policies, checked through the real interfaces."""
import time

import ldap3
import psycopg2
import pytest

from dobermann.company.core.directory import DirectoryError


def pg_ok(co, user, database, password=None):
    try:
        psycopg2.connect(host=co.ip("db01"), user=user, password=password or co.password(user), dbname=database, connect_timeout=8).close()
        return True
    except psycopg2.OperationalError:
        return False


# (department, database, may connect): each role reaches only its own data.
RBAC = [("finance", "erp", True), ("finance", "hr", False), ("warehouse", "erp", True), ("warehouse", "hr", False),
        ("hr", "hr", True), ("hr", "customers", False), ("sales", "customers", True), ("operations", "customers", True)]


@pytest.mark.parametrize("dept,database,allowed", RBAC)
def test_database_access_by_role(co, dept, database, allowed):
    assert pg_ok(co, co.user(dept=dept).username, database) is allowed


def test_role_decisions_are_logged(co):
    co.company.policy.authorize(co.user(dept="sales"), "db.read", "hr.payroll")
    assert any(d["action"] == "db.read" and not d["ok"] for d in co.company.policy.decisions)


def test_ssh_only_for_admins_and_the_right_departments(co):
    policy, hosts = co.company.policy, "db01"
    assert policy.check(co.user(role="dba", kind="admin"), "login.ssh", "db01")[0]
    assert not policy.check(co.user(dept="finance"), "login.ssh", "jump01")[0]
    assert not policy.check(co.user(role="helpdesk"), "login.ssh", "db01")[0]


def test_clearance_blocks_high_labels(co):
    policy = co.company.policy
    assert not policy.check(co.user(dept="sales"), "share.read", "hr")[0]
    assert policy.check(co.user(dept="hr"), "share.read", "hr")[0]
    assert not policy.check(co.user(dept="operations"), "db.read", "hr.payroll")[0]


# -- authentication -----------------------------------------------------------------
def test_password_rules(co):
    bad = co.company.policy.password_problems("jdoe", "short")
    assert bad and any("12" in m for m in bad)
    assert co.company.policy.password_problems("jdoe", "jdoe-Strong-99!")  # contains the name
    assert not co.company.policy.password_problems("someone", "Harbor-Willow-3821")


def test_cannot_reuse_a_recent_password(co):
    user = co.company.directory.get(co.user(dept="operations", index=3).username)
    first = co.password(user.username)
    co.company.directory.set_password(user, "Juniper-Lantern-7781")
    with pytest.raises(DirectoryError):
        co.company.directory.set_password(user, first)
    with pytest.raises(DirectoryError):
        co.company.directory.set_password(user, "Juniper-Lantern-7781")


def test_lockout_after_five_failures(co):
    user = co.user(dept="operations", index=4).username
    directory = co.company.directory
    for _ in range(5):
        assert not directory.authenticate(user, "wrong", "ldap", "dc01").ok
    assert directory.get(user).locked()
    assert not directory.authenticate(user, co.password(user), "ldap", "dc01").ok   # right password, still locked
    directory.unlock(user)
    assert directory.authenticate(user, co.password(user), "ldap", "dc01").ok


def test_separation_of_duties_is_refused(co):
    user = co.user(dept="finance", index=1).username
    with pytest.raises(DirectoryError, match="separation of duties"):
        co.company.directory.set_roles(user, {"employee", "finance", "finance-approver"})
    assert co.company.policy.role_conflict({"sysadmin", "security-analyst"})


def test_privileged_roles_need_an_admin_account(co):
    with pytest.raises(DirectoryError, match="administrator"):
        co.company.directory.set_roles(co.user(dept="operations", index=5).username, {"employee", "sysadmin"})


# -- joiner, mover, leaver -------------------------------------------------------------
def test_disabling_a_user_ends_every_session(co):
    """Open live sessions across four interfaces, then disable the user once."""
    user = co.user(dept="support", index=2)
    name, password, src = user.username, co.password(user.username), co.ip(user.workstation)
    co.web_login(src, "mail01", name)
    co.web_login(src, "intra01", name)
    server = ldap3.Server(co.ip("dc01"), get_info=ldap3.NONE)
    link = ldap3.Connection(server, f"uid={name},ou=People,dc=brackenfield,dc=local", password, source_address=co.ip("ws-it-02"))
    assert link.bind()
    before = sum(1 for s in co.company.sessions.items.values() if s.user == name)
    assert before >= 2
    co.company.directory.set_disabled(name, True)
    try:
        assert not any(s.user == name for s in co.company.sessions.items.values())
        assert not co.company.directory.authenticate(name, password, "webmail", "mail01").ok
        link2 = ldap3.Connection(server, f"uid={name},ou=People,dc=brackenfield,dc=local", password, source_address=co.ip("ws-it-02"))
        assert not link2.bind()
        assert "access revoked" in co.log("dc01", "directory.log")
    finally:
        co.company.directory.set_disabled(name, False)


def test_moving_department_drops_the_old_role(co):
    user = co.user(dept="warehouse", index=5)
    name = user.username
    assert pg_ok(co, name, "erp")
    co.company.directory.move(name, "support")
    try:
        assert co.company.directory.get(name).dept == "support"
        assert not pg_ok(co, name, "erp")
        assert pg_ok(co, name, "customers")
    finally:
        co.company.directory.move(name, "warehouse")


def test_idle_session_times_out(co):
    user = co.user(dept="sales", index=1).username
    session = co.company.sessions.open(user, "webmail", "mail01", "127.0.0.1")
    session.seen -= co.company.sessions.idle_seconds + 1
    assert co.company.sessions.get(session.id, "webmail") is None


# -- the written policy documents come from the same values ----------------------------
def test_documents_match_the_rules(co):
    documents = {d["id"]: d for d in co.company.policy.documents()}
    assert str(co.company.policy.auth["min_length"]) in documents["IS-03"]["body"]
    assert documents["IS-02"]["kind"] == "enforced" and "{{" not in documents["IS-02"]["body"]
    assert "finance and finance-approver" in documents["IS-02"]["body"]
    assert [d["id"] for d in co.company.policy.documents()][:1] == ["IS-01"]


def test_audit_reports_exactly_the_planted_gaps(co):
    checks = {}
    for finding in co.company.audit():
        checks.setdefault(finding.check, []).append(finding.subject)
    assert "rpemberton" in checks["leaver-enabled"]
    assert any(name == "jhansen" for name in checks["role-creep"])
    assert len(checks["stale-password"]) == 4
    assert set(checks) >= {"leaver-enabled", "role-creep", "stale-password", "anonymous-ftp", "open-cache",
                           "default-password", "broad-sudo", "exposed-key", "password-in-file", "exception-mfa", "exception-lockout"}
    assert "role-conflict" not in checks and "admin-naming" not in checks
