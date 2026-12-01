"""Every native log format becomes the same kind of event. No company is needed:
the lines below are written exactly as layer 1 writes them."""
import datetime as dt
import json

import pytest
import yaml

from dobermann.collector.normalize import Inventory, normalize, to_utc
from dobermann.company.core.settings import PACKAGE

PKT = dt.timezone(dt.timedelta(hours=5))
NOW = dt.datetime(2026, 12, 25, 9, 0, tzinfo=dt.timezone.utc)
HOSTS = {"web01": "10.10", "api01": "10.20", "vpn01": "10.30", "mail01": "10.40", "dc01": "20.10", "db01": "20.20", "files01": "20.30", "intra01": "20.40",
         "erp01": "20.50", "cache01": "20.60", "backup01": "20.70", "rdgw01": "20.80", "jump01": "30.10", "fw01": "30.1", "sw01": "30.2", "prn01": "40.250",
         "ws-fin-03": "40.12"}
INVENTORY = Inventory({"domain": "brackenfield.local", "prefix": "127.10", "internet": "127.66", "hosts": {n: {"ip": f"127.10.{ip}"} for n, ip in HOSTS.items()}},
                      yaml.safe_load((PACKAGE / "company.yaml").read_text("utf-8")))
H = "Dec 25 13:32:28 "
WIN = "/C/Windows/System32/winevt/Logs/Security.jsonl"


def event(host, path, line, now=NOW):
    return normalize(host, path if path.startswith("/") else "/var/log/" + path, line, INVENTORY, now, PKT)


def windows(number, **data):
    return json.dumps({"TimeCreated": "2026-12-25T01:49:17.120", "Computer": "ws-fin-03", "Channel": "Security", "EventID": number, "Message": "m", "EventData": data})


def web(rest, src="127.66.6.6"):
    return f'{src} - {rest}'


T = "[25/Dec/2026:13:32:28 +0500]"
CASES = [
    # host, file, line, expected event type, other expected fields
    ("fw01", "firewall.log", H + 'fw01 filterd[812]: DROP IN=internet OUT=servers SRC=127.66.6.77 DST=127.10.20.20 PROTO=TCP DPT=5432 REASON="default deny"',
     "network.connection.denied", dict(timestamp="2026-12-25T08:32:28.000Z", source="firewall", src_ip="127.66.6.77", src_zone="internet", dest_ip="127.10.20.20",
                                       dest_host="db01", dest_port=5432, dest_service="postgres", user=None, outcome="denied", reason="default deny")),
    ("fw01", "firewall.log", H + 'fw01 filterd[812]: ACCEPT IN=workstations OUT=servers SRC=127.10.40.12 DST=127.10.20.30 PROTO=TCP DPT=30004 REASON="rule 22"',
     "network.connection.allowed", dict(src_host="ws-fin-03", dest_service="ftp-data", outcome="allowed")),
    ("dc01", "directory.log", H + "dc01 authd[9]: result=failure user='ext-dmercer' service=vpn resource=vpn01 src=127.66.0.201 reason=\"wrong password\"",
     "auth.login.failure", dict(user="ext-dmercer", dest_host="vpn01", dest_port=443, reason="wrong password", is_primary=1)),
    ("dc01", "directory.log", H + "dc01 authd[9]: result=success user='BRACKENFIELD\\\\JDoe' service=erp resource=erp01 src=127.10.40.12 reason=\"ok\"",
     "auth.login.success", dict(user="jdoe", outcome="success", reason=None, dest_port=None)),
    ("dc01", "directory.log", H + "dc01 authd[9]: result=failure user='adm-x' service=ssh resource=jump01 src=127.10.40.12 reason=\"one-time code required\"",
     "auth.mfa.required", dict(outcome=None)),
    ("dc01", "directory.log", H + "dc01 authd[9]: account locked user=jdoe src=127.10.40.12", "account.locked", dict(user="jdoe")),
    ("dc01", "directory.log", H + 'dc01 authd[9]: access revoked user=jdoe reason="roles changed" sessions_ended=2', "account.access_revoked", dict(reason="roles changed")),
    ("dc01", "directory.log", H + 'dc01 slapd[9]: src=127.10.40.12 BIND dn="uid=jdoe,ou=people,dc=brackenfield,dc=local" result=49', "auth.login.failure", dict(user="jdoe", is_primary=0)),
    ("dc01", "directory.log", H + 'dc01 slapd[9]: src=127.10.40.12 BIND dn="" result=0', "directory.bind", {}),
    ("dc01", "directory.log", H + 'dc01 slapd[9]: src=127.10.40.12 SEARCH user=- base="dc=brackenfield" scope=2 result=50 entries=0', "directory.search", dict(user=None, outcome="denied")),
    ("dc01", "directory.log", H + "dc01 slapd[9]: src=127.10.40.12 modifyRequest user=jdoe refused", "directory.change_refused", dict(user="jdoe")),
    ("dc01", "named/queries.log", H + "dc01 named[9]: client 127.10.40.12#5000: query: nope.brackenfield.local IN A -> NXDOMAIN", "dns.query", dict(src_port=5000, outcome="failure", dest_port=53)),
    ("web01", "nginx/access.log", web(f'- {T} "GET /track?ref=BF-100037 HTTP/1.1" 200 4182 "-" "curl/7.88.1"'), "web.request",
     dict(timestamp="2026-12-25T08:32:28.000Z", outcome="success", src_zone="internet", dest_host="web01")),
    ("erp01", "nginx/access.log", web(f'- {T} "POST /login HTTP/1.1" 401 900 "-" "x"'), "auth.login.failure", dict(is_primary=0)),
    ("erp01", "nginx/access.log", web(f'jdoe {T} "POST /login HTTP/1.1" 302 0 "-" "x"'), "auth.login.success", dict(user="jdoe")),
    ("api01", "nginx/access.log", web(f'someone@else.example {T} "POST /v1/token HTTP/1.1" 200 90 "-" "x"'), "auth.login.success", dict(user="someone@else.example")),
    ("api01", "nginx/access.log", web(f'- {T} "GET /v1/shipments HTTP/1.1" 401 90 "-" "x"'), "auth.token.failure", {}),
    ("erp01", "nginx/access.log", web(f'jdoe {T} "GET /m/payments HTTP/1.1" 403 90 "-" "x"'), "web.request", dict(outcome="denied")),
    ("jump01", "auth.log", H + "jump01 sshd[9]: Accepted password for adm-x from 127.10.40.12 port 50111 ssh2", "auth.login.success", dict(src_port=50111, dest_port=22, is_primary=0)),
    ("backup01", "auth.log", H + "backup01 sshd[9]: Accepted publickey for svc_backup from 127.10.30.10 port 50111 ssh2: SHA256:abc/+", "auth.login.success", dict(is_primary=1, src_host="jump01")),
    ("jump01", "auth.log", H + "jump01 sshd[9]: Failed password for invalid user root from 127.10.40.12 port 5 ssh2 [unknown user]", "auth.login.failure", dict(user="root", reason="unknown user")),
    ("jump01", "auth.log", H + "jump01 sshd[9]: pam_unix(sshd:session): session opened for user adm-x by (uid=0)", "session.start", dict(user="adm-x")),
    ("jump01", "auth.log", H + "jump01 sshd[9]: pam_unix(sshd:session): session closed for user adm-x", "session.end", {}),
    ("backup01", "auth.log", H + "backup01 sudo[9]: svc_backup : TTY=pts/0 ; PWD=/home/svc_backup ; USER=root ; COMMAND=/bin/cat /etc/shadow", "privilege.sudo", dict(user="svc_backup")),
    ("backup01", "auth.log", H + "backup01 sudo[9]: x : command not allowed ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/rm ", "privilege.denied", dict(outcome="denied", reason="command not allowed")),
    ("backup01", "auth.log", H + "backup01 su[9]: FAILED SU (to root) jdoe on pts/0", "privilege.su", dict(user="jdoe", outcome="failure")),
    ("backup01", "auth.log", H + "backup01 passwd[9]: password changed for jdoe", "account.password_changed", {}),
    ("db01", "audit/audit.log", 'type=EXECVE msg=audit(1798187548.250) user="www-data" src="127.66.6.6" cwd="/srv" cmd="id"', "process.start",
     dict(timestamp="2026-12-25T08:32:28.250Z", user="www-data", src_ip="127.66.6.6")),
    ("db01", "syslog", H + "db01 systemd[1]: Stopping postgres by root", "service.changed", dict(user="root")),
    ("db01", "syslog", H + "db01 crontab[9]: (root) REPLACE (root)", "task.created", {}),
    ("ws-fin-03", WIN, windows(4625, TargetUserName="jdoe", IpAddress="127.10.40.71", LogonType=10, FailureReason="wrong password"), "auth.login.failure",
     dict(timestamp="2026-12-24T20:49:17.120Z", user="jdoe", dest_host="ws-fin-03", dest_port=3389, reason="wrong password")),
    ("ws-fin-03", WIN, windows(4625, TargetUserName="jdoe", IpAddress="127.10.40.71", FailureReason="one-time code required"), "auth.mfa.required", {}),
    ("ws-fin-03", WIN, windows(4624, TargetUserName="jdoe", IpAddress="127.10.40.71"), "auth.login.success", {}),
    ("ws-fin-03", WIN, windows(4634, TargetUserName="jdoe", IpAddress="127.10.40.71"), "session.end", {}),
    ("ws-fin-03", WIN, windows(4663, SubjectUserName="jdoe", ObjectName="C:\\a.txt", AccessMask="WriteData"), "file.write", {}),
    ("ws-fin-03", WIN, windows(4688, SubjectUserName="jdoe", NewProcessName="whoami", CommandLine="whoami /all", IpAddress="127.10.40.71"), "process.start", {}),
    ("ws-fin-03", WIN, windows(4689, SubjectUserName="jdoe", ProcessName="x", ProcessId=5), "process.end", {}),
    ("ws-fin-03", WIN, windows(4698, SubjectUserName="jdoe", TaskName="t", TaskContent="c"), "task.created", {}),
    ("ws-fin-03", WIN, windows(4740, TargetUserName="jdoe"), "account.locked", dict(is_primary=0)),
    ("ws-fin-03", WIN, windows(1102, SubjectUserName="jdoe"), "log.cleared", dict(user="jdoe")),
    ("db01", "postgresql/postgresql.log", "2026-12-25 13:32:28 [4812] svc_report@erp 127.10.90.12(50100) LOG:  connection authorized: user=svc_report database=erp application_name=x",
     "auth.login.success", dict(timestamp="2026-12-25T08:32:28.000Z", user="svc_report", src_ip="127.10.90.12", src_zone="vpn", dest_port=5432)),
    ("db01", "postgresql/postgresql.log", "2026-12-25 13:32:28 [4812] svc_report@erp 127.10.90.12(50100) LOG:  statement: SELECT 1", "db.query", {}),
    ("db01", "postgresql/postgresql.log", "2026-12-25 13:32:28 [4812] svc_report@erp 127.10.90.12(50100) LOG:  disconnection", "session.end", {}),
    ("db01", "postgresql/postgresql.log", '2026-12-25 13:32:28 [4812] x@erp 127.10.90.12(50100) FATAL:  password authentication failed for user "x"', "auth.login.failure", {}),
    ("db01", "postgresql/postgresql.log", "2026-12-25 13:32:28 [4812] x@erp 127.10.90.12(50100) ERROR:  permission denied for table payroll", "access.denied", dict(outcome="denied")),
    ("db01", "postgresql/postgresql.log", '2026-12-25 13:32:28 [4812] x@erp 127.10.90.12(50100) ERROR:  relation "y" does not exist', "db.error", {}),
    ("cache01", "redis/redis.log", '1798187548.250000 [0 127.10.10.10:5000] "keys" "*"', "cache.command", dict(src_host="web01", dest_port=6379)),
    ("files01", "samba/audit.log", H + "files01 smbd[9]: session_setup|jdoe|127.10.90.10|fail (wrong password)", "auth.login.failure", dict(reason="wrong password", dest_port=4450)),
    ("files01", "samba/audit.log", H + "files01 smbd[9]: jdoe|127.10.90.10|read|ok|projects/TMS migration/deploy notes.txt", "file.read", dict(user="jdoe", outcome="success")),
    ("files01", "samba/audit.log", H + "files01 smbd[9]: jdoe|127.10.90.10|read|STATUS_ACCESS_DENIED|hr/x", "access.denied", dict(outcome="denied")),
    ("files01", "samba/audit.log", H + "files01 smbd[9]: jdoe|127.10.90.10|delete|STATUS_OBJECT_NAME_NOT_FOUND|public/x", "file.delete", dict(outcome="failure")),
    ("files01", "vsftpd.log", H + 'files01 vsftpd[9]: [anonymous] OK LOGIN: Client "127.10.40.12"', "auth.login.success", dict(user="anonymous", is_primary=1)),
    ("files01", "vsftpd.log", H + 'files01 vsftpd[9]: [jdoe] FAIL LOGIN: Client "127.10.40.12"', "auth.login.failure", dict(is_primary=0)),
    ("files01", "vsftpd.log", H + 'files01 vsftpd[9]: [jdoe] OK DOWNLOAD "/public/a b.csv", 512 bytes: Client "127.10.40.12"', "file.read", {}),
    ("vpn01", "vpn.log", H + "vpn01 vpnd[9]: session started user=ext-dmercer src=127.66.0.201 pool_ip=127.10.90.10", "vpn.session.start", dict(src_ip="127.66.0.201", assigned_ip="127.10.90.10")),
    ("vpn01", "vpn.log", H + "vpn01 vpnd[9]: session ended user=ext-dmercer pool_ip=127.10.90.10", "vpn.session.end", dict(assigned_ip="127.10.90.10")),
    ("vpn01", "vpn.log", H + "vpn01 vpnd[9]: connect user=x src=127.66.0.201 pool_ip=127.10.90.10 dst=db01.brackenfield.local:5432", "vpn.connect", dict(dest_host="db01", dest_ip="127.10.20.20", dest_service="postgres")),
    ("vpn01", "vpn.log", H + 'vpn01 vpnd[9]: connect failed user=x pool_ip=127.10.90.10 dst=evil.example:80 reason="Could not resolve host: evil.example"', "vpn.failed", dict(dest_host=None, dest_port=80)),
    ("vpn01", "vpn.log", H + "vpn01 vpnd[9]: closed user=x dst=db01:5432 sent=10 received=20", "vpn.closed", {}),
    ("vpn01", "vpn.log", H + "vpn01 vpnd[9]: tunnel refused user='x' src=127.66.0.201", "vpn.refused", dict(outcome="denied")),
    ("mail01", "mail.log", H + "mail01 postfix/smtpd[9]: client=127.66.6.6 sasl_username=jdoe auth=failed", "auth.login.failure", dict(dest_port=25)),
    ("mail01", "mail.log", H + "mail01 postfix/smtpd[9]: NOQUEUE: reject: RCPT from 127.66.6.6: 554 Relay access denied; from=<a@b> to=<c@d>", "mail.rejected", dict(reason="554 Relay access denied")),
    ("mail01", "mail.log", H + "mail01 postfix/smtpd[9]: 1A2B: client=127.66.6.6 from=<a@b> to=<c@d,e@f> size=10 status=delivered", "mail.delivered", {}),
    ("prn01", "print.log", H + "prn01 rawprintd[9]: job=17 src=127.10.40.12 bytes=100", "print.job", dict(dest_port=9100)),
    ("sw01", "device.log", H + "sw01 login[9]: success user='admin' src=127.10.30.10 proto=telnet reason=\"local account\"", "auth.login.success", dict(is_primary=1, dest_port=23)),
    ("sw01", "device.log", H + "sw01 cli[9]: user=admin src=127.10.30.10 cmd=\"show running-config\"", "device.command", {}),
    ("fw01", "device.log", H + "fw01 webadmin[9]: user=adm-x src=127.10.30.10 removed rule 3", "config.changed", dict(dest_port=443)),
    ("erp01", "erp.log", H + "erp01 erp[9]: login failed user='jdoe' src=127.10.40.12 reason=\"wrong password\"", "auth.login.failure", dict(user="jdoe", is_primary=0)),
    ("api01", "api.log", H + "api01 api[9]: token refused email='a@b.example' src=127.66.6.6", "auth.login.failure", dict(is_primary=1, user="a@b.example")),
    ("web01", "www.log", H + "web01 www[9]: portal login ok email='a@b.example' src=127.66.6.6", "auth.login.success", dict(is_primary=1)),
    ("erp01", "erp.log", H + "erp01 erp[9]: access denied user=jdoe action=erp.use resource=payments src=127.10.40.12", "access.denied", {}),
    ("erp01", "erp.log", H + "erp01 erp[9]: diagnostics user=jdoe command='ping -c 3 db01; id'", "app.diagnostics", {}),
    ("erp01", "erp.log", H + "erp01 erp[9]: payment created supplier=\"O'Neill\" amount=50 user=jdoe", "app.payment_created", {}),
    ("erp01", "erp.log", H + "erp01 erp[9]: separation of duties: jdoe tried to approve own payment 7", "access.denied", dict(user="jdoe")),
    ("web01", "www.log", H + "web01 www[9]: query failed: syntax error | SELECT 1 WHERE ref = 'a|b'", "db.error", dict(reason="syntax error")),
    ("intra01", "intranet.log", H + "intra01 intranet[9]: upload file='note.php' user=jdoe src=127.10.40.12", "app.file_uploaded", {}),
    ("intra01", "intranet.log", H + "intra01 intranet[9]: record viewed subject=boss user=jdoe pay=yes", "app.record_viewed", {}),
    ("intra01", "intranet.log", H + "intra01 intranet[9]: account reset subject=jdoe user=helper src=127.10.40.12", "account.password_changed", dict(user="helper")),
    ("intra01", "intranet.log", H + "intra01 intranet[9]: password change user='jdoe' src=127.10.40.12 result=\"The current password is wrong.\"", "account.password_changed", dict(outcome="failure")),
    ("mail01", "webmail.log", H + "mail01 webmail[9]: sent user=jdoe to=a@b,c@d src=127.10.40.12", "mail.sent", {}),
    ("rdgw01", "/C/inetpub/logs/rdweb.log", "login ok user=jdoe src=127.10.40.12", "auth.login.success", dict(source="rdweb", timestamp="2026-12-25T09:00:00.000Z")),
]


@pytest.mark.parametrize("host,path,line,kind,expected", CASES, ids=[f"{c[1].rsplit('/', 1)[-1]}-{c[3]}-{n}" for n, c in enumerate(CASES)])
def test_each_format(host, path, line, kind, expected):
    got = event(host, path, line)
    assert got["event_type"] == kind, got
    assert {k: got.get(k) for k in expected} == expected
    assert got["raw"] == line and got["host"] == host


def test_three_failed_logins_are_the_same_idea():
    kinds = {(e["event_type"], e["outcome"]) for e in (event(*c[:3]) for c in CASES if c[3] == "auth.login.failure")}
    assert kinds == {("auth.login.failure", "failure")}


# -- time ------------------------------------------------------------------------------
def test_a_syslog_year_is_worked_out():
    new_year = dt.datetime(2027, 1, 1, 0, 5, tzinfo=PKT)
    assert to_utc((12, 31, dt.time(23, 59)), new_year, PKT).isoformat() == "2026-12-31T18:59:00+00:00"
    assert to_utc((1, 1, dt.time(0, 4)), new_year, PKT).isoformat() == "2026-12-31T19:04:00+00:00"
    assert to_utc((2, 29, dt.time(1)), new_year, PKT).year == 2024


def test_a_wrong_clock_does_not_lose_the_line():
    got = event("db01", "audit/audit.log", 'type=EXECVE msg=audit(99999999999999999.0) user="x" src="-" cwd="/" cmd="id"')
    assert got["event_type"] == "process.start" and got["details"]["time_source"] == "collected" and got["src_ip"] is None


# -- text chosen by an attacker -----------------------------------------------------------
@pytest.mark.parametrize("host,path,line,user,src", [
    ("dc01", "directory.log", H + "dc01 authd[9]: result=failure user='a\\' src=1.1.1.1 reason=\"ok\"' service=vpn resource=vpn01 src=127.66.6.6 reason=\"unknown user\"",
     "a' src=1.1.1.1 reason=\"ok\"", "127.66.6.6"),
    ("jump01", "auth.log", H + "jump01 sshd[9]: Failed password for invalid user x from 1.1.1.1 port 1 ssh2 [y] from 127.66.6.6 port 22 ssh2 [unknown user]",
     "x from 1.1.1.1 port 1 ssh2 [y]", "127.66.6.6"),
    ("files01", "samba/audit.log", H + "files01 smbd[9]: session_setup|x|1.1.1.1|ok|127.66.6.6|fail (unknown user)", "x|1.1.1.1|ok", "127.66.6.6"),
    ("files01", "vsftpd.log", H + 'files01 vsftpd[9]: [x] OK LOGIN: Client "1.1.1.1"] FAIL LOGIN: Client "127.66.6.6"', 'x] ok login: client "1.1.1.1"', "127.66.6.6"),
    ("mail01", "mail.log", H + "mail01 postfix/smtpd[9]: client=127.66.6.6 sasl_username=x auth=ok auth=failed", "x auth=ok", "127.66.6.6"),
    ("api01", "nginx/access.log", web(f'x [01/Jan/2020:00:00:00 +0000] \\x22GET / {T} "POST /v1/token HTTP/1.1" 401 9 "-" "x"'), "\\x22get /", "127.66.6.6"),
])
def test_forged_fields_do_not_win(host, path, line, user, src):
    got = event(host, path, line)
    assert got["event_type"] == "auth.login.failure" and got["src_ip"] == src
    assert got["user"].endswith(user.lower().rsplit("\\", 1)[-1])


@pytest.mark.parametrize("path,line", [
    ("auth.log", "complete nonsense"), ("auth.log", H + "jump01 sshd[9]: something new"), (WIN, "[1, 2]"), (WIN, '{"EventID": 4624}'), (WIN, "[" * 100000),
    ("postgresql/postgresql.log", "2026-99-99 13:32:28 [1] a@b 1.1.1.1(1) LOG:  disconnection"), ("strange.log", "hello"), ("audit/audit.log", "\x00\ufffd"),
])
def test_what_nobody_understands_is_kept(path, line):
    got = event("jump01", path, line)
    assert got["event_type"] == "unparsed" and got["raw"] == line
