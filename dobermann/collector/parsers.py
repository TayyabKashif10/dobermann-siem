"""One small parser per native log format.

Each takes a line (already without its syslog header, where there is one) and
returns the common fields it found. Much of a log line is text an attacker can
choose, such as a user name, so patterns are anchored to the parts written by the
service itself and must match the whole line.

Fields a parser may return: event_type, when, user, outcome, reason, src_ip,
src_port, dest (name or address), dest_ip, dest_port, dest_service, assigned_ip,
is_primary, and details (anything else worth keeping).

`is_primary` is 0 when the line repeats a login decision that the directory has
already logged, so logins can be counted once.
"""
from __future__ import annotations

import ast
import datetime as dt
import json
import re
from typing import Callable

MONTHS = {m: n for n, m in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}
MFA = "one-time code required"
IP = r"[\d.]+"
REPR = r"'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\""             # how Python's repr() writes a string

WINDOWS_PATH = "/C/Windows/System32/winevt/Logs/"
IIS_PATH = "/C/inetpub/logs/"
LINUX_PATH = "/var/log/"
APPS = ("www", "api", "erp", "intranet", "webmail", "vpnportal", "fwadmin", "printerweb", "rdweb")
# The policy's name for a login, where it differs from the service's name in the inventory.
LOGIN_SERVICES = {"vpn": "vpnportal"}


class Unparsed(ValueError):
    def __init__(self, when=None) -> None:
        """Create a parse error that can carry a partially recovered timestamp."""
        super().__init__("not understood")
        self.when = when


def unquote(text: str) -> str:
    """Decode a quoted log value when it is a valid Python string literal."""
    try:
        return str(ast.literal_eval(text))
    except (ValueError, SyntaxError):
        return text[1:-1]


def full(pattern: str, text: str) -> re.Match | None:
    """Match a service message against its complete expected format."""
    return re.fullmatch(pattern, text, re.S)


def login(ok: bool, user: str | None, src: str | None, service: str, primary: bool = False, reason: str | None = None, **more) -> dict:
    """Build a common login event, including whether the record is authoritative."""
    # An MFA prompt belongs between a correct password and a final login decision.
    if ok:
        kind, outcome = "auth.login.success", "success"
    elif reason == MFA:
        kind, outcome = "auth.mfa.required", None
    else:
        kind, outcome = "auth.login.failure", "failure"
    return {
        "event_type": kind,
        "outcome": outcome,
        "user": user,
        "src_ip": src,
        "dest_service": service,
        "is_primary": int(primary),
        "reason": None if ok else reason,
        **more,
    }


def denied(user: str | None, src: str | None, reason: str, **details) -> dict:
    """Build a denied-access event with the logged policy details."""
    return {"event_type": "access.denied", "outcome": "denied", "user": user, "src_ip": src, "reason": reason, "details": details}


# -- network and directory ------------------------------------------------------------
def firewall(program: str, text: str) -> dict | None:
    """Parse a firewall decision with its network endpoints and ports."""
    if m := full(rf'(ACCEPT|DROP) IN=(\S+) OUT=(\S+) SRC=({IP}) DST=({IP}) PROTO=(\S+) DPT=(\d+) REASON="(.*)"', text):
        ok = m[1] == "ACCEPT"
        return {"event_type": f"network.connection.{'allowed' if ok else 'denied'}", "outcome": "allowed" if ok else "denied", "src_ip": m[4],
                "dest_ip": m[5], "dest_port": int(m[7]), "reason": m[8], "details": {"proto": m[6].lower(), "from_zone": m[2], "to_zone": m[3]}}


def directory(program: str, text: str) -> dict | None:
    """Parse directory authentication, search, and account-management messages."""
    if program == "authd":
        if m := full(rf'result=(success|failure) user=({REPR}) service=(\S+) resource=(\S+) src=(\S+) reason="(.*)"', text):
            return login(m[1] == "success", unquote(m[2]), m[5], LOGIN_SERVICES.get(m[3], m[3]), True, m[6], dest=m[4])
        if m := full(r"account locked user=(\S+) src=(\S+)", text):
            return {"event_type": "account.locked", "user": m[1], "src_ip": m[2]}
        if m := full(r'access revoked user=(\S+) reason="(.*)" sessions_ended=(\d+)', text):
            return {"event_type": "account.access_revoked", "user": m[1], "reason": m[2], "details": {"sessions_ended": int(m[3])}}
    if program == "slapd" and (m := full(rf"src=({IP}) (.*)", text)):
        src, rest = m[1], m[2]
        common = {"src_ip": src, "dest_service": "ldap"}
        if m := full(r'BIND dn="(.*)" result=(\d+)', rest):
            if not m[1]:
                return {**common, "event_type": "directory.bind", "outcome": "success" if m[2] == "0" else "failure", "details": {"anonymous": True}}
            name = m[1].split(",")[0].split("=")[-1] if "=" in m[1] else m[1]
            return login(m[2] == "0", name, src, "ldap", details={"dn": m[1], "result": int(m[2])})
        if m := full(r'SEARCH user=(\S+) base="(.*)" scope=(\d+) result=(\d+) entries=(\d+)', rest):
            outcome = {"0": "success", "4": "success", "50": "denied"}.get(m[4], "failure")
            return {**common, "event_type": "directory.search", "user": m[1], "outcome": outcome, "details": {"base": m[2], "scope": int(m[3]), "entries": int(m[5])}}
        if m := full(r"(\w+) user=(\S+) refused", rest):
            return {**common, "event_type": "directory.change_refused", "user": m[2], "outcome": "denied", "details": {"operation": m[1]}}
        if m := full(r"malformed message: (.*)", rest):
            return {**common, "event_type": "directory.malformed", "outcome": "failure", "reason": m[1]}


def dns(program: str, text: str) -> dict | None:
    """Parse a resolver query and its resulting status."""
    if m := full(rf"client ({IP})#(\d+): query: (.*) IN (\S+) -> (\w+)", text):
        return {"event_type": "dns.query", "src_ip": m[1], "src_port": int(m[2]), "dest_service": "dns", "outcome": "success" if m[5] == "NOERROR" else "failure",
                "reason": None if m[5] == "NOERROR" else m[5], "details": {"query": m[3], "type": m[4], "answer": m[5]}}


def vpn(program: str, text: str) -> dict | None:
    """Parse tunnel authentication, session assignments, and connection messages."""
    if m := full(rf"session started user=(\S+) src=({IP}) pool_ip=({IP})", text):
        return {"event_type": "vpn.session.start", "outcome": "success", "user": m[1], "src_ip": m[2], "assigned_ip": m[3], "dest_service": "vpnportal"}
    if m := full(rf"session ended user=(\S+) pool_ip=({IP})", text):
        return {"event_type": "vpn.session.end", "user": m[1], "assigned_ip": m[2]}
    if m := full(rf"tunnel refused user=({REPR}) src=({IP})", text):
        return {"event_type": "vpn.refused", "outcome": "denied", "user": unquote(m[1]), "src_ip": m[2], "dest_service": "socks"}
    if m := full(rf"connect user=(\S+) src=({IP}) pool_ip=({IP}) dst=(.*):(\d+)", text):
        return {"event_type": "vpn.connect", "outcome": "allowed", "user": m[1], "src_ip": m[2], "assigned_ip": m[3], "dest": m[4], "dest_port": int(m[5])}
    if m := full(rf'connect failed user=(\S+) pool_ip=({IP}) dst=(.*?):(\d+) reason="(.*)"', text):
        return {"event_type": "vpn.failed", "outcome": "failure", "user": m[1], "assigned_ip": m[2], "dest": m[3], "dest_port": int(m[4]), "reason": m[5]}
    if m := full(r"closed user=(\S+) dst=(.*):(\d+) sent=(\d+) received=(\d+)", text):
        return {"event_type": "vpn.closed", "user": m[1], "dest": m[2], "dest_port": int(m[3]), "details": {"bytes_sent": int(m[4]), "bytes_received": int(m[5])}}


# -- hosts ----------------------------------------------------------------------------
def auth(program: str, text: str) -> dict | None:
    """Parse authentication and privilege changes from a host's auth log."""
    if program == "sshd":
        if m := full(rf"Accepted (\w+) for (.*) from ({IP}) port (\d+) ssh2(?:: (\S+))?", text):
            # The directory decides passwords; keys are decided by sshd alone.
            return login(True, m[2], m[3], "ssh", m[1] == "publickey", src_port=int(m[4]), details={"method": m[1], "key": m[5]})
        if m := full(rf"Failed password for (invalid user )?(.*) from ({IP}) port (\d+) ssh2 \[([^\]]*)\]", text):
            return login(False, m[2], m[3], "ssh", reason=m[5], src_port=int(m[4]), details={"method": "password"})
        if m := full(r"pam_unix\(sshd:session\): session (opened|closed) for user (\S+)(?: by \(uid=0\))?", text):
            return {"event_type": f"session.{'start' if m[1] == 'opened' else 'end'}", "user": m[2], "details": {"service": "ssh"}}
    if program == "sudo" and (m := full(r"(\S+) : (command not allowed ; |incorrect password attempt ; )?TTY=\S+ ; PWD=(.*?) ; USER=(\S+) ; COMMAND=(.*)", text)):
        details = {"command": m[5].rstrip(), "cwd": m[3], "subject": m[4]}
        if m[2]:
            return {"event_type": "privilege.denied", "outcome": "denied", "user": m[1], "reason": m[2].removesuffix(" ; "), "details": details}
        return {"event_type": "privilege.sudo", "outcome": "success", "user": m[1], "details": details}
    if program == "su" and (m := full(r"(FAILED SU )?\(to (.*)\) (\S+) on \S+", text)):
        return {"event_type": "privilege.su", "outcome": "failure" if m[1] else "success", "user": m[3], "details": {"subject": m[2]}}
    if program == "passwd" and (m := full(r"password changed for (\S+)", text)):
        return {"event_type": "account.password_changed", "outcome": "success", "user": m[1], "details": {"subject": m[1]}}


def audit(line: str) -> dict | None:
    """Decode and validate a line from the Linux process audit log."""
    if m := full(r'type=EXECVE msg=audit\((\d+\.\d+)\) user="([^"]*)" src="([^"]*)" cwd="([^"]*)" cmd="([^"]*)"', line):
        return {"when": float(m[1]), "event_type": "process.start", "user": m[2], "src_ip": m[3], "details": {"command": m[5], "cwd": m[4]}}


def syslog(program: str, text: str) -> dict | None:
    """Parse the supported service and task messages from the general system log."""
    if program == "systemd" and (m := full(r"(Stopping|Starting) (\S+) by (\S+)", text)):
        return {"event_type": "service.changed", "user": m[3], "details": {"service": m[2], "action": "stop" if m[1] == "Stopping" else "start"}}
    if program == "crontab" and (m := full(r"\((\S+)\) REPLACE \((\S+)\)", text)):
        return {"event_type": "task.created", "user": m[1], "details": {"kind": "crontab"}}


def windows(line: str) -> dict | None:
    """Convert a Windows Security event ID and fields to a common event."""
    record = json.loads(line)
    data, number = record["EventData"], record["EventID"]
    text = lambda key: str(data[key]) if data.get(key) is not None else None
    user, src = text("TargetUserName") or text("SubjectUserName"), text("IpAddress")
    details = {"event_id": number, "message": record.get("Message")}
    event = {"user": user, "src_ip": src, "details": details}
    if number in (4624, 4625):
        event = login(number == 4624, user, src, "rdp", reason=text("FailureReason"), details={**details, "logon_type": data.get("LogonType")})
    elif number == 4634:
        event["event_type"] = "session.end"
    elif number == 4663:
        access = {"ReadData": "read", "WriteData": "write"}.get(text("AccessMask"), "access")
        event["event_type"] = f"file.{access}"
        details["path"] = text("ObjectName")
    elif number == 4688:
        event["event_type"] = "process.start"
        details.update(command=text("CommandLine"), process=text("NewProcessName"))
    elif number == 4689:
        event["event_type"] = "process.end"
        details.update(process=text("ProcessName"), pid=data.get("ProcessId"))
    elif number == 4698:
        event["event_type"] = "task.created"
        details.update(kind="scheduled task", name=text("TaskName"), command=text("TaskContent"))
    elif number == 4740:
        event.update(event_type="account.locked", is_primary=0)          # the directory logs it too
    elif number == 1102:
        event["event_type"] = "log.cleared"
    else:
        event["event_type"] = "windows.other"
    return {"when": dt.datetime.fromisoformat(record["TimeCreated"]), **event}


def device(program: str, text: str) -> dict | None:
    """Parse device command and configuration records."""
    if program == "login" and (m := full(rf'(success|failure) user=({REPR}) src=(\S+) proto=telnet reason="(.*)"', text)):
        # A local account never reaches the directory, so this is the only record of it.
        local = m[4] == "local account"
        return login(m[1] == "success", unquote(m[2]), m[3], "telnet", local, m[4], details={"local_account": local})
    if program == "cli" and (m := full(r'user=(.*?) src=(\S+) cmd="(.*)"', text)):
        return {"event_type": "device.command", "user": m[1], "src_ip": m[2], "dest_service": "telnet", "details": {"command": m[3]}}
    if program == "webadmin" and (m := full(r"user=(\S+) src=(\S+) (.*)", text)):
        return {"event_type": "config.changed", "outcome": "success", "user": m[1], "src_ip": m[2], "dest_service": "fwadmin", "details": {"change": m[3]}}


# -- data stores and files ------------------------------------------------------------------
def postgres(line: str) -> dict | None:
    """Parse PostgreSQL login, statement, or error messages."""
    m = full(rf"(\d{{4}}-\d\d-\d\d \d\d:\d\d:\d\d) \[(\d+)\] (.*?)@(.*?) ({IP})\((\d+)\) (LOG|ERROR|FATAL):  (.*)", line)
    if not m:
        return None
    level, text = m[7], m[8]
    details = {"database": m[4], "session": int(m[2])}
    event = {"user": m[3], "src_ip": m[5], "src_port": int(m[6]), "dest_service": "postgres", "details": details}
    if level == "LOG" and text.startswith("connection authorized: "):
        event = login(True, m[3], m[5], "postgres", src_port=int(m[6]), details={**details, "application": text.rpartition("application_name=")[2]})
    elif level == "LOG" and text == "disconnection":
        event["event_type"] = "session.end"
    elif level == "LOG" and text.startswith("statement: "):
        event["event_type"] = "db.query"
        details["statement"] = text.removeprefix("statement: ")
    elif level == "FATAL" and text.startswith("password authentication failed"):
        event = login(False, m[3], m[5], "postgres", reason="password authentication failed", src_port=int(m[6]), details=details)
    elif level != "LOG" and text.startswith("permission denied"):
        event.update(event_type="access.denied", outcome="denied", reason=text)
    elif level != "LOG":
        event.update(event_type="db.error", outcome="failure", reason=text)
    else:
        return None
    return {"when": dt.datetime.fromisoformat(m[1]), **event}


def redis(line: str) -> dict | None:
    """Parse a cache command and capture its arguments and caller."""
    if m := full(rf'(\d+\.\d+) \[0 ({IP}):(\d+)\] "(.*)"', line):
        command, *args = m[4].split('" "')
        return {"when": float(m[1]), "event_type": "cache.command", "src_ip": m[2], "src_port": int(m[3]), "dest_service": "redis",
                "details": {"command": command.upper(), "args": args}}


FILE_ACTIONS = {"shares": "list", "list": "list", "read": "read", "write": "write", "delete": "delete"}


def samba(program: str, text: str) -> dict | None:
    """Parse a Samba share operation or authentication message."""
    if text.startswith("session_setup|"):
        if m := full(rf"session_setup\|(.*)\|({IP})\|(ok|fail \((.*)\))", text):
            return login(m[3] == "ok", m[1], m[2], "smb", reason=m[4])
    elif m := full(rf"([^|]*)\|({IP})\|(.*?)\|(ok|STATUS_\w+)\|(.*)", text):
        user, src, action, result, path = m.groups()
        if result == "STATUS_ACCESS_DENIED":
            return {**denied(user, src, result, action=action, path=path), "dest_service": "smb"}
        return {"event_type": f"file.{FILE_ACTIONS.get(action, 'other')}", "outcome": "success" if result == "ok" else "failure", "user": user, "src_ip": src,
                "dest_service": "smb", "reason": None if result == "ok" else result, "details": {"path": path, "action": action}}


def ftp(program: str, text: str) -> dict | None:
    """Parse a file transfer, directory operation, or FTP login."""
    m = full(rf'\[(.*)\] (OK|FAIL) (LOGIN|DELETE|DOWNLOAD|UPLOAD)(?: "(.*)")?(?:, (\d+) bytes)?: Client "({IP})"', text)
    if not m:
        return None
    if m[3] == "LOGIN":
        anonymous = m[1].lower() in ("anonymous", "ftp")              # never reaches the directory
        return login(m[2] == "OK", m[1], m[6], "ftp", anonymous, details={"anonymous": anonymous})
    return {"event_type": {"DELETE": "file.delete", "DOWNLOAD": "file.read", "UPLOAD": "file.write"}[m[3]], "outcome": "success" if m[2] == "OK" else "failure",
            "user": m[1], "src_ip": m[6], "dest_service": "ftp", "details": {"path": m[4], "bytes": int(m[5]) if m[5] else None}}


def mail(program: str, text: str) -> dict | None:
    """Parse SMTP login, delivery, and rejection records."""
    if m := full(rf"client=({IP}) sasl_username=(.*) auth=(ok|failed)", text):
        return login(m[3] == "ok", m[2], m[1], "smtp")
    if m := full(rf"NOQUEUE: reject: RCPT from ({IP}): (\d+ [^;]*); from=<(.*)> to=<(.*)>", text):
        return {"event_type": "mail.rejected", "outcome": "denied", "src_ip": m[1], "dest_service": "smtp", "reason": m[2], "details": {"from": m[3], "to": [m[4]]}}
    if m := full(rf"([0-9A-F]+): client=({IP}) from=<(.*)> to=<(.*)> size=(\d+) status=(\w+)", text):
        return {"event_type": "mail.delivered", "outcome": "success", "src_ip": m[2], "dest_service": "smtp",
                "details": {"queue_id": m[1], "from": m[3], "to": m[4].split(","), "bytes": int(m[5])}}


def printing(program: str, text: str) -> dict | None:
    """Parse a printer job or refusal."""
    if m := full(rf"job=(\d+) src=({IP}) bytes=(\d+)", text):
        return {"event_type": "print.job", "outcome": "success", "src_ip": m[2], "dest_service": "printer", "details": {"job": m[1], "bytes": int(m[3])}}


# -- web ------------------------------------------------------------------------------------
LOGIN_PAGES = {"/login", "/portal/login", "/v1/token"}


def nginx(line: str) -> dict | None:
    # Quotes inside every field are escaped by the server, so only one '] "' can exist.
    """Parse an access record, including its HTTP outcome and original request."""
    m = full(rf'({IP}) - ([^"]*) \[([^\]"]+)\] "(\S+) ([^"]*) HTTP/1\.1" (\d{{3}}) (\d+) "([^"]*)" "([^"]*)"', line)
    if not m:
        return None
    status, method, url = int(m[6]), m[4], m[5]
    day, month, rest = m[3].split("/", 2)
    when = dt.datetime.strptime(f"{day} {MONTHS[month]} {rest}", "%d %m %Y:%H:%M:%S %z")
    details = {"method": method, "url": url, "status": status, "bytes": int(m[7]), "referer": None if m[8] == "-" else m[8], "agent": m[9]}
    page = url.split("?", 1)[0]
    event = {"event_type": "web.request", "outcome": "denied" if status == 403 else "failure" if status >= 400 else "success"}
    if method == "POST" and page in LOGIN_PAGES and status in (200, 302, 401):
        # A 401 here may only mean "now enter your code"; the directory's record tells them apart.
        event = login(status != 401, None, None, "", reason=f"HTTP {status}")
    elif status == 401:
        event = {"event_type": "auth.token.failure", "outcome": "failure", "reason": "HTTP 401", "is_primary": 0}
    return {**event, "when": when, "user": m[2], "src_ip": m[1], "dest_service": "web", "details": details}


def app(name: str, text: str) -> dict | None:
    """Messages of the company's own web applications."""
    event = _app(name, text)
    if event is not None and event.get("src_ip"):
        event.setdefault("dest_service", name)
    return event


def _app(name: str, text: str) -> dict | None:
    """Recognize login, policy, and business activity in a web app's log message."""
    # Staff logins repeat the directory's decision. Portal customer logins originate here.
    if m := full(r"login ok user=(\S+) src=(\S+)", text):
        return login(True, m[1], m[2], name)
    if m := full(rf'login failed user=({REPR}) src=(\S+) reason="(.*)"', text):
        return login(False, unquote(m[1]), m[2], name, reason=m[3])
    if m := full(rf"(?:portal login (ok|failed)|token (issued|refused)) email=({REPR}) src=(\S+)", text):
        ok = (m[1] or m[2]) in ("ok", "issued")
        return login(ok, unquote(m[3]), m[4], name, True, "wrong e-mail address or password", details={"customer_portal": True})
    if m := full(r"unauthenticated request src=(\S+) path=(.*)", text):
        return {"event_type": "auth.token.failure", "outcome": "failure", "src_ip": m[1], "details": {"url": m[2]}}

    if m := full(r"access denied user=(\S+) action=(\S+) resource=(.*) src=(\S+)", text):
        return denied(m[1], m[4], "role does not allow it", action=m[2], resource=m[3])
    if m := full(r"separation of duties: (\S+) tried to approve own payment (\d+)", text):
        return denied(m[1], None, "separation of duties", action="payment.approve", resource=m[2])

    if m := full(r"query failed: (.*?) \| (.*)", text):
        return {"event_type": "db.error", "outcome": "failure", "reason": m[1], "details": {"statement": m[2]}}
    if m := full(r"(database|upstream) error: (.*)", text):
        return {"event_type": "db.error" if m[1] == "database" else "app.upstream_error", "outcome": "failure", "reason": m[2]}

    if m := full(rf"diagnostics user=(\S+) command=({REPR})", text):
        return {"event_type": "app.diagnostics", "user": m[1], "details": {"command": unquote(m[2])}}
    if m := full(rf"update module=(\S+) id=(\d+) value=({REPR}) user=(\S+)", text):
        return {"event_type": "app.record_updated", "outcome": "success", "user": m[4], "details": {"module": m[1], "record": int(m[2]), "value": unquote(m[3])}}
    if m := full(r"order created user=(\S+)", text):
        return {"event_type": "app.order_created", "outcome": "success", "user": m[1]}
    if m := full(rf"payment created supplier=({REPR}) amount=(\d+) user=(\S+)", text):
        return {"event_type": "app.payment_created", "outcome": "success", "user": m[3], "details": {"supplier": unquote(m[1]), "amount": int(m[2])}}
    if m := full(r"payment approved id=(\d+) user=(\S+)", text):
        return {"event_type": "app.payment_approved", "outcome": "success", "user": m[2], "details": {"payment": int(m[1])}}

    if m := full(r"record viewed subject=(\S+) user=(\S+) pay=(yes|no)", text):
        return {"event_type": "app.record_viewed", "outcome": "success", "user": m[2], "details": {"subject": m[1], "pay": m[3] == "yes"}}
    if m := full(r"leave (approved|declined) subject=(\S+) user=(\S+)", text):
        return {"event_type": "app.leave_decided", "outcome": "success", "user": m[3], "details": {"subject": m[2], "decision": m[1]}}
    if m := full(rf"upload file=({REPR}) user=(\S+) src=(\S+)", text):
        return {"event_type": "app.file_uploaded", "outcome": "success", "user": m[2], "src_ip": m[3], "details": {"path": unquote(m[1])}}
    if m := full(r"account (unlock|reset) subject=(\S+) user=(\S+) src=(\S+)", text):
        return {"event_type": "account.unlocked" if m[1] == "unlock" else "account.password_changed", "outcome": "success", "user": m[3], "src_ip": m[4],
                "details": {"subject": m[2]}}
    if m := full(rf'password change user=({REPR}) src=(\S+) result="(.*)"', text):
        ok, who = m[3] == "Your password has been changed.", unquote(m[1])
        return {"event_type": "account.password_changed", "outcome": "success" if ok else "failure", "user": who, "src_ip": m[2],
                "reason": None if ok else m[3], "details": {"subject": who}}
    if m := full(r"sent user=(\S+) to=(.*) src=(\S+)", text):
        return {"event_type": "mail.sent", "outcome": "success", "user": m[1], "src_ip": m[3], "details": {"to": m[2].split(",")}}


# -- which parser reads which file ----------------------------------------------------------
# File name -> (source name, parser). The first group has a syslog header on every line.
WITH_HEADER: dict[str, tuple[str, Callable]] = {
    "firewall.log": ("firewall", firewall), "directory.log": ("directory", directory), "auth.log": ("auth", auth), "vpn.log": ("vpn", vpn),
    "named/queries.log": ("dns", dns), "samba/audit.log": ("samba", samba), "vsftpd.log": ("ftp", ftp), "mail.log": ("mail", mail),
    "print.log": ("print", printing), "device.log": ("device", device), "syslog": ("syslog", syslog),
    **{f"{name}.log": (name, lambda program, text: app(program, text)) for name in APPS if name != "rdweb"},
}
WHOLE_LINE: dict[str, tuple[str, Callable]] = {
    "nginx/access.log": ("nginx", nginx), "postgresql/postgresql.log": ("postgres", postgres), "redis/redis.log": ("redis", redis),
    "audit/audit.log": ("audit", audit), "Security.jsonl": ("windows", windows),
    "rdweb.log": ("rdweb", lambda line: app("rdweb", line)),               # written without a time
}
HEADER = re.compile(r"([A-Z][a-z]{2}) +(\d+) (\d\d):(\d\d):(\d\d) (\S+) ([^\s\[]+)\[(\d+)\]: (.*)", re.S)
ROTATED = re.compile(r"\.(\d{10})$")                                       # HostLog adds the time of rotation


def _file(path: str) -> str:
    """Map the log's virtual path to its parser key, ignoring rotation suffixes."""
    path = ROTATED.sub("", path)
    return next((path[len(folder):] for folder in (LINUX_PATH, IIS_PATH, WINDOWS_PATH) if path.startswith(folder)), path)


def known(path: str) -> bool:
    """Report whether the file path has a registered parser."""
    file = _file(path)
    return file in WITH_HEADER or file in WHOLE_LINE


def source_of(path: str) -> str:
    """Return the source label for a log path, or unknown if unregistered."""
    file = _file(path)
    found = WITH_HEADER.get(file) or WHOLE_LINE.get(file)
    return found[0] if found else "unknown"


def parse(path: str, line: str) -> dict:
    """The fields in one line, or Unparsed (with the time, if that much could be read)."""
    file, when = _file(path), None
    try:
        # Some formats carry their own timestamp. Syslog supplies it in the header.
        if file in WHOLE_LINE:
            event = WHOLE_LINE[file][1](line)
        elif file in WITH_HEADER and (m := HEADER.fullmatch(line)):
            when = (MONTHS[m[1]], int(m[2]), dt.time(int(m[3]), int(m[4]), int(m[5])))
            event = WITH_HEADER[file][1](m[7], m[9])
            if event is not None:
                event.setdefault("when", when)
        else:
            event = None
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):   # not what the service writes: someone else wrote it
        event = None
    # Preserve any header time even when the rest of the line is unrecognized.
    if event is None:
        raise Unparsed(when)
    return event
