"""SSH with the system's own client and asyncssh, shells, sudo, pivoting, Telnet."""
import asyncio
import os
import shutil
import subprocess
import time

import asyncssh
import pytest

from dobermann.company.seed import BACKUP_KEY
from dobermann.company.shell.base import ShellIO
from dobermann.company.shell.linux import LinuxShell
from dobermann.company.shell.windows import WindowsShell


def shell(co, host="web01", user="root", cls=LinuxShell):
    async def make():
        return cls(co.company, co.company.hosts[host], user, "127.0.0.1")
    return co.run(make())


def sh(co, line, host="web01", user="root", stdin=""):
    result = co.run(shell(co, host, user).execute(line, stdin))
    return result.out + result.err


async def login(co, src, host, user, answers, command=None, key=None):
    """Keyboard-interactive login that answers each prompt in turn."""
    left = list(answers)

    class Client(asyncssh.SSHClient):
        def kbdint_auth_requested(self):
            return ""

        def kbdint_challenge_received(self, name, instructions, lang, prompts):
            return [left.pop(0) if left else "" for _ in prompts]

    async with asyncssh.connect(co.ip(host), 22, local_addr=(src, 0), username=user, known_hosts=None, config=None, agent_path=None,
                                client_keys=[key] if key else None, client_factory=Client, preferred_auth="publickey,keyboard-interactive") as conn:
        return await conn.run(command)


@pytest.mark.parametrize("line,expected", [
    ("echo hello world | wc -w", "2\n"),
    ("echo 'a b' \"c d\"", "a b c d\n"),
    ("X=5; echo $X-${X}", "5-5\n"),
    ("echo $(whoami)@`hostname`", "root@web01\n"),
    ("false || echo no && echo yes", "no\nyes\n"),
    ("false && echo hidden; echo $?", "1\n"),
    ("printf x 2>/dev/null; echo $?", "127\n"),
    ("echo one > /tmp/a; echo two >> /tmp/a; cat < /tmp/a | sort -r", "two\none\n"),
    ("cat /nope 2>&1 | grep -c 'No such'", "1\n"),
    ("cd /etc; ls host*", "hostname\nhosts\n"),
    ("echo -n hi | base64 | base64 -d", "hi"),
    ("grep -r PRETTY /etc/os-release | cut -d '\"' -f2", "Debian GNU/Linux 12 (bookworm)\n"),
    ("# only a comment", ""),
    ("echo a;echo b", "a\nb\n"),
])
def test_shell_language(co, line, expected):
    assert sh(co, line) == expected


@pytest.mark.parametrize("line", ["echo 'open", "| ls", "ls >", "echo $(oops", "ls && ", ";;", "&&", "cat", "grep", "ssh", "curl", "tar", "nc a", "chmod", "sudo -l", "\x00\xff", "$(", "a=b=c", "find / -perm zz"])
def test_shell_survives_nonsense(co, line):
    assert isinstance(sh(co, line), str)


def test_script_recursion_stops(co):
    assert "nesting" in sh(co, "echo 'sh /tmp/r.sh' > /tmp/r.sh; sh /tmp/r.sh")


def test_file_permissions(co):
    assert "Permission denied" in sh(co, "cat /etc/shadow", user="www-data")
    assert "Permission denied" in sh(co, "echo x > /etc/passwd", user="www-data")
    assert "Permission denied" in sh(co, "rm -rf /etc", user="www-data")
    assert "root:!" in sh(co, "cat /etc/shadow")
    assert sh(co, "echo mine > /tmp/f; cat /tmp/f", user="www-data") == "mine\n"


def test_tar_cannot_write_outside_the_disk(co):
    import io
    import tarfile
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        info = tarfile.TarInfo("../../../../../../evil.txt")
        info.size = 2
        tar.addfile(info, io.BytesIO(b"hi"))
    disk = co.company.hosts["web01"].vfs
    disk.write("/tmp/evil.tar", buffer.getvalue())
    sh(co, "cd /tmp; tar xf evil.tar")
    assert disk.exists("/evil.txt") and not (disk.root.parent / "evil.txt").exists()


def test_admin_needs_password_and_code(co):
    admin = co.user(role="sysadmin", kind="admin").username
    src = co.ip("ws-it-05")
    done = co.run(login(co, src, "jump01", admin, [co.password(admin), co.code(admin)], "whoami; hostname"))
    assert done.stdout == f"{admin}\njump01\n"
    for answers in ([co.password(admin)], [co.password(admin), "000000"], ["wrong"]):
        with pytest.raises(asyncssh.PermissionDenied):
            co.run(login(co, src, "jump01", admin, answers, "whoami"))
    co.company.directory.unlock(admin)
    log = co.log("jump01", "auth.log")
    assert f"Accepted password for {admin} from {src}" in log and f"Failed password for {admin} from {src}" in log


def test_ordinary_staff_cannot_use_ssh(co):
    user = co.user(dept="sales").username
    with pytest.raises(asyncssh.PermissionDenied):
        co.run(login(co, co.ip("ws-sal-02"), "jump01", user, [co.password(user)], "id"))


def test_system_ssh_client_with_the_stolen_key(co, tmp_path):
    """The unmodified OpenSSH client, a key from the jump host, and careless sudo."""
    client = shutil.which("ssh")
    if not client:
        pytest.skip("no ssh client on this PC")
    key = tmp_path / "id"
    key.write_text(co.company.hosts["jump01"].vfs.read_text(BACKUP_KEY), newline="\n")
    if os.name == "nt":
        subprocess.run(["icacls", str(key), "/inheritance:r", "/grant:r", f"{os.environ['USERNAME']}:F"], check=True, capture_output=True)
    done = subprocess.run([client, "-F", "none", "-i", str(key), "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", f"UserKnownHostsFile={tmp_path / 'known'}",
                           f"svc_backup@{co.ip('backup01')}", "whoami; cat /backup/nightly/hr.sql; sudo cat /backup/nightly/hr.sql | grep -c payroll; sudo id"],
                          capture_output=True, text=True, timeout=30, stdin=subprocess.DEVNULL)
    lines = done.stdout.splitlines()
    assert lines[0] == "svc_backup" and int(lines[1]) > 100, done.stderr
    assert "Permission denied" in done.stderr and "not allowed to execute" in done.stderr
    assert "COMMAND=/bin/cat /backup/nightly/hr.sql" in co.log("backup01", "auth.log")


def test_pivot_shows_the_middle_host(co):
    """jump01 -> backup01 with a real nested SSH connection."""
    out = sh(co, f"ssh -i {BACKUP_KEY} svc_backup@backup01 'hostname; who'", host="jump01")
    assert out.startswith("backup01\n") and co.ip("jump01") in out
    assert "timed out" in sh(co, "nc -z db01 22", host="web01")
    assert "succeeded" in sh(co, "nc -z db01 5432", host="web01")
    assert "refused" in sh(co, "nc -z db01 445", host="jump01")


def test_interactive_session_with_nested_ssh_and_sudo(co):
    admin = co.user(role="sysadmin", kind="admin", index=1).username

    async def talk():
        left = [co.password(admin), co.code(admin)]

        class Client(asyncssh.SSHClient):
            def kbdint_auth_requested(self):
                return ""

            def kbdint_challenge_received(self, name, instructions, lang, prompts):
                return [left.pop(0) for _ in prompts]
        async with asyncssh.connect(co.ip("jump01"), 22, local_addr=(co.ip("ws-it-06"), 0), username=admin, known_hosts=None, config=None,
                                    agent_path=None, client_keys=None, client_factory=Client) as conn:
            process = await conn.create_process(term_type="xterm")
            seen = ""

            async def until(text, send=None):
                nonlocal seen
                if send is not None:
                    process.stdin.write(send + "\n")
                seen = ""
                while text not in seen:
                    seen += await asyncio.wait_for(process.stdout.read(4096), 8)
                return seen
            await until("$ ")
            await until("password for", "sudo -i")
            secret = await until("# ", co.password(admin))
            assert co.password(admin) not in secret
            assert "root\r\n" in await until("# ", "whoami")
            await until("$ ", "exit")
            await until("Password:", f"ssh {admin}@files01")
            await until("Verification code:", co.password(admin))
            assert "files01" in await until("$ ", co.code(admin))
            assert "files01\r\n" in await until("$ ", "hostname")
            await until("closed", "exit")
            assert "jump01\r\n" in await until("$ ", "hostname")
            process.stdin.write("exit\n")
            await asyncio.wait_for(process.wait_closed(), 8)
    co.run(talk(), 60)


def test_killing_a_service_really_stops_it(co):
    assert "successful" not in sh(co, "systemctl stop www", user="www-data")
    assert co.reachable(co.outside(), "web01", 80)
    sh(co, "systemctl stop www")
    assert not co.reachable(co.outside(), "web01", 80)
    sh(co, "systemctl start www")
    assert co.reachable(co.outside(), "web01", 80)


def test_windows_shell(co):
    owner = co.user(dept="finance")
    disk = co.company.hosts[owner.workstation].vfs

    async def make():
        return WindowsShell(co.company, co.company.hosts[owner.workstation], owner.username, "127.0.0.1", password=co.password(owner.username))
    cmd = co.run(make())
    run = lambda line: (lambda r: r.out + r.err)(co.run(cmd.execute(line)))
    assert run("whoami") == f"brackenfield\\{owner.username}\n"
    assert "Welcome.txt" in run("dir Desktop")
    run("echo secret> Documents\\a.txt & copy Documents\\a.txt Downloads")
    assert run("type C:\\Users\\%USERNAME%\\Downloads\\a.txt").strip() == "secret"
    assert "finance" in run("dir \\\\files01") and "Budget.csv" in run("dir \\\\files01\\finance")
    assert "ACCESS_DENIED" in run("dir \\\\files01\\hr")
    assert "denied" in run("type C:\\Windows\\System32\\winevt\\Logs\\Security.jsonl").lower()
    assert "denied" in run("wevtutil cl Security").lower()
    import base64
    assert run("powershell -enc " + base64.b64encode("whoami".encode("utf-16-le")).decode()).startswith("brackenfield")
    log = disk.read_text("/C/Windows/System32/winevt/Logs/Security.jsonl")
    assert '"EventID": 4688' in log and "powershell -enc" in log
    for line in ("dir", "net", "copy", "type", "del nothing", "\\\\", "schtasks /create", "ping", "%", "^", 'type "', "net user nobody"):
        run(line)


def test_telnet_default_login_controls_the_live_network(co):
    def session(host, src, lines):
        with co.tcp(src, host, 23) as sock:
            sock.sendall("".join(line + "\r\n" for line in lines).encode())
            data = b""
            sock.settimeout(4)
            try:
                while chunk := sock.recv(65536):
                    data += chunk
            except TimeoutError:
                pass
            return data.decode("latin-1")
    src = co.ip("erp01")
    assert "Login failed" in session("sw01", src, ["admin", "nope", "x", "y", "x", "y"])
    assert "prn01" in session("sw01", src, ["admin", "admin", "show interfaces", "exit"])
    session("sw01", src, ["admin", "admin", "configure terminal", "interface prn01", "shutdown", "end", "end", "exit"])
    assert not co.reachable(co.ip("ws-fin-02"), "prn01", 9100)
    session("sw01", src, ["admin", "admin", "configure terminal", "interface prn01", "no shutdown", "end", "end", "exit"])
    assert co.reachable(co.ip("ws-fin-02"), "prn01", 9100)
    assert "Login failed" in session("fw01", co.ip("jump01"), ["admin", "admin", "a", "b", "a", "b"])
    assert 'success user=\'admin\'' in co.log("sw01", "device.log")
