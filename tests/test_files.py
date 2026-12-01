"""FTP, file shares, mail, printing and remote desktop."""
import ftplib
import io
import smtplib
import struct
import time

import pytest

from dobermann.company.core import clients
from dobermann.company.core.fabric import NetError


def ftp(co, user, password, src=None):
    client = ftplib.FTP(timeout=8, source_address=(src or co.ip("ws-fin-02"), 0))
    client.connect(co.ip("files01"), 21)
    client.login(user, password)
    return client


def test_ftp_for_staff(co):
    user = co.user(dept="finance").username
    client = ftp(co, user, co.password(user))
    assert set(client.nlst()) == {"public", "projects", "finance"}
    client.cwd("finance")
    client.storbinary("STOR q1.csv", io.BytesIO(b"a,b\n1,2\n"))
    got = io.BytesIO()
    client.retrbinary("RETR q1.csv", got.write)
    assert got.getvalue() == b"a,b\n1,2\n" and client.size("q1.csv") == 8
    client.delete("q1.csv")
    lines = []
    client.retrlines("LIST", lines.append)
    assert any("Budget.csv" in line for line in lines)
    for command in ("CWD /hr", "RETR /hr/Salary review.csv", "CWD /../../etc", "RETR /../../../etc/shadow", "STOR /public/x"):
        with pytest.raises(ftplib.error_perm):
            client.voidcmd(command)
    client.quit()
    with pytest.raises(ftplib.error_perm):
        ftp(co, user, "wrong")
    assert "OK UPLOAD" in co.log("files01", "vsftpd.log") and "FAIL LOGIN" in co.log("files01", "vsftpd.log")


def smb(co, user, password=None, src=None):
    return co.run(clients.smb_connect(co.company.fabric, src or co.ip("ws-fin-02"), "files01", user, password or co.password(user)))


def test_shares(co):
    user = co.user(dept="hr").username
    link = smb(co, user)
    ask = lambda **k: co.run(link.ask(**k))
    assert set(ask(op="shares")["shares"]) == {"public", "projects", "hr"}
    assert any(e["name"] == "Salary review.csv" for e in ask(op="list", share="hr", path="")["entries"])
    ask(op="write", share="hr", path="new/a.txt", data="aGk=")
    assert ask(op="read", share="hr", path="new\\a.txt")["data"] == "aGk="
    ask(op="delete", share="hr", path="new/a.txt")
    for request in ({"op": "read", "share": "finance", "path": "Budget.csv"}, {"op": "read", "share": "hr", "path": "../finance/Budget.csv"},
                    {"op": "read", "share": "hr", "path": "../../../etc/shadow"}, {"op": "write", "share": "public", "path": "x", "data": ""},
                    {"op": "list", "share": "..", "path": ""}, {"op": "delete", "share": "hr", "path": ""}, {"op": "nonsense", "share": "hr"}):
        with pytest.raises(NetError):
            ask(**request)
    link.close()
    with pytest.raises(NetError):
        smb(co, user, "wrong")
    assert f"{user}|{co.ip('ws-fin-02')}|read|STATUS_ACCESS_DENIED|finance/Budget.csv" in co.log("files01", "samba/audit.log")


def test_mail_from_outside_reaches_the_inbox(co):
    user = co.user(dept="support")
    with smtplib.SMTP(co.ip("mail01"), 25, timeout=8, source_address=(co.outside(), 0)) as mail:
        mail.sendmail("someone@outside.example", [user.email], "Subject: Hello there\r\n\r\nBody text.\r\n")
        for address in ("victim@elsewhere.example", "nobody@brackenfield.local"):
            with pytest.raises(smtplib.SMTPRecipientsRefused):
                mail.sendmail("someone@outside.example", [address], "Subject: x\r\n\r\nx")
    cookie = co.web_login(co.outside(), "mail01", user.username)
    inbox = co.http(co.outside(), "GET", "https://mail01/", {"Cookie": cookie}).text
    assert "Hello there" in inbox
    log = co.log("mail01", "mail.log")
    assert "Relay access denied" in log and "status=delivered" in log


def test_mail_login(co):
    user = co.user(dept="support").username
    with smtplib.SMTP(co.ip("mail01"), 25, timeout=8) as mail:
        mail.login(user, co.password(user))
    with smtplib.SMTP(co.ip("mail01"), 25, timeout=8) as mail, pytest.raises(smtplib.SMTPAuthenticationError):
        mail.login(user, "wrong")


def test_printing(co):
    with co.tcp(co.ip("ws-fin-02"), "prn01", 9100) as sock:
        sock.sendall(b"%!PS secret budget")
    time.sleep(0.3)
    disk = co.company.hosts["prn01"].vfs
    assert any(disk.read(f"/spool/{e.name}") == b"%!PS secret budget" for e in disk.list("/spool"))
    assert "18" in co.http(co.ip("ws-fin-02"), "GET", "http://prn01/").text


# -- remote desktop ------------------------------------------------------------------
def test_scanner_sees_genuine_rdp(co):
    """The probe every RDP scanner sends, asking for TLS or NLA."""
    with co.tcp(co.ip("jump01"), "ws-fin-01", 3389) as sock:
        sock.sendall(struct.pack(">BBH", 3, 0, 19) + bytes([14, 0xE0, 0, 0, 0, 0, 0]) + struct.pack("<BBHI", 1, 0, 8, 3))
        reply = sock.recv(100)
    assert reply[:2] == b"\x03\x00" and reply[5] == 0xD0 and reply[11] == 3 and struct.unpack("<I", reply[15:19])[0] == 5


def test_desktop_session(co):
    owner = co.user(dept="finance")
    connect = lambda user, host, password=None, code=None: co.run(clients.rdp_connect(co.company.fabric, co.ip("rdgw01"), host, user, password or co.password(user), code))
    link = connect(owner.username, owner.workstation)
    ask = lambda **k: co.run(link.ask(**k))
    assert any(e["name"] == "Documents" for e in ask(op="list", path=f"C:\\Users\\{owner.username}")["entries"])
    ask(op="write", path=f"C:\\Users\\{owner.username}\\Documents\\x.txt", data="aGVsbG8=")
    assert ask(op="run", command="type Documents\\x.txt")["out"].strip() == "hello"
    assert ask(op="run", command="cd Documents")["prompt"].endswith("Documents>")
    assert ask(op="list", path="\\\\files01")["entries"]
    with pytest.raises(NetError):
        ask(op="read", path="C:\\nope.txt")
    link.close()
    for args in ((owner.username, "ws-fin-01"), (owner.username, owner.workstation, "wrong")):
        with pytest.raises(NetError):
            connect(*args)
    admin = co.user(role="sysadmin", kind="admin").username
    with pytest.raises(NetError, match="one-time code"):
        connect(admin, owner.workstation)
    connect(admin, owner.workstation, None, co.code(admin)).close()
    time.sleep(0.2)
    log = co.company.hosts[owner.workstation].vfs.read_text("/C/Windows/System32/winevt/Logs/Security.jsonl")
    assert '"EventID": 4624' in log and '"EventID": 4625' in log and '"EventID": 4634' in log and co.ip("rdgw01") in log
