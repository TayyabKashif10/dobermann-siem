"""SSH: the real protocol, ending in the simulated Linux shell."""
from __future__ import annotations

import asyncio

import asyncssh

from ..core.host import Service
from ..shell.base import ShellExit, ShellIO
from ..shell.linux import LinuxShell


class _Server(asyncssh.SSHServer):
    def __init__(self, service: "SshService") -> None:
        self.service = service
        self.src, self.sport = "-", 0
        self.password = ""

    def connection_made(self, conn: asyncssh.SSHServerConnection) -> None:
        self.conn = conn
        self.src, self.sport = conn.get_extra_info("peername")[:2]
        conn.set_extra_info(company_src=self.src)
        if not self.service.company.fabric.admit(self.src, self.service.host.name, self.service.port, conn.abort,
                                                 lambda: not conn.is_closed()):
            conn.abort()

    def log(self, message: str) -> None:
        self.service.host.log.syslog("auth.log", "sshd", message)

    def begin_auth(self, username: str) -> bool:
        self.username = username
        return True

    # -- keys ------------------------------------------------------------------
    def public_key_auth_supported(self) -> bool:
        return True

    def validate_public_key(self, username: str, key: asyncssh.SSHKey) -> bool:
        company, host = self.service.company, self.service.host
        user = company.directory.users.get(username)
        path = f"/home/{username}/.ssh/authorized_keys"
        ok = False
        if user and user.active() and not company.policy.mfa_required(user, "ssh") and host.vfs.exists(path):
            allowed = [line.split()[:2] for line in host.vfs.read_text(path).splitlines() if line.strip()]
            ok = key.export_public_key().decode().split()[:2] in allowed
        ok = ok and company.policy.authorize(user, "login.ssh", host.name)
        if ok:
            self.log(f"Accepted publickey for {username} from {self.src} port {self.sport} ssh2: {key.get_fingerprint()}")
        return ok

    # -- passwords ----------------------------------------------------------------
    def password_auth_supported(self) -> bool:
        return True

    def validate_password(self, username: str, password: str) -> bool:
        return self.check(username, password, None).ok

    def check(self, username: str, password: str, code: str | None):
        result = self.service.company.directory.authenticate(username, password, "ssh", self.service.host.name, self.src, code)
        if result.ok:
            self.log(f"Accepted password for {username} from {self.src} port {self.sport} ssh2")
        elif not (result.needs_code and code is None):
            known = "" if result.user else "invalid user "
            self.log(f"Failed password for {known}{username} from {self.src} port {self.sport} ssh2 [{result.reason}]")
        return result

    def kbdint_auth_supported(self) -> bool:
        return True

    def get_kbdint_challenge(self, username, lang, submethods):
        return "", "", "", [("Password: ", False)]

    def validate_kbdint_response(self, username, responses):
        if len(responses) != 1:
            return False
        if self.password:                                 # second round: the one-time code
            password, self.password = self.password, ""
            return self.check(username, password, responses[0].strip() or "-").ok
        result = self.check(username, responses[0], None)
        if result.needs_code:
            self.password = responses[0]
            return "", "", "", [("Verification code: ", True)]
        return result.ok


class ProcessIO(ShellIO):
    interactive = True

    def __init__(self, process: asyncssh.SSHServerProcess) -> None:
        self.process = process
        self.session = None

    async def write(self, text: str) -> None:
        self.process.stdout.write(text)
        await self.process.stdout.drain()

    async def readline(self, prompt: str = "", echo: bool = True) -> str | None:
        if prompt:
            self.process.stdout.write(prompt)
        channel = self.process.channel
        if not echo:
            channel.set_echo(False)
        try:
            while True:
                try:
                    line = await self.process.stdin.readline()
                    break
                except asyncssh.BreakReceived:            # Ctrl-C drops the current line
                    self.process.stdout.write("^C\n" + prompt)
                except asyncssh.TerminalSizeChanged:
                    continue
        except (asyncssh.Error, OSError):
            return None
        finally:
            if not echo:
                channel.set_echo(True)
                self.process.stdout.write("\n")
        if self.session:
            import time
            self.session.seen = time.time()
        return line.rstrip("\r\n") if line else None


class SshService(Service):
    name, program = "ssh", "/usr/sbin/sshd -D"

    def _host_key(self) -> asyncssh.SSHKey:
        path = self.company.state / "ssh" / f"{self.host.name}.key"
        if not path.exists():
            path.parent.mkdir(exist_ok=True)
            path.write_bytes(asyncssh.generate_private_key("ssh-ed25519").export_private_key())
        return asyncssh.read_private_key(path)

    async def open(self) -> None:
        self.servers = [await asyncssh.listen(
            self.host.ip, self.port, server_factory=lambda: _Server(self), server_host_keys=[self._host_key()],
            process_factory=self.session, config=None, agent_forwarding=False, x11_forwarding=False, allow_scp=False,
            login_timeout=60, gss_host=None, max_startups="200:30:400", server_version="OpenSSH_9.2p1", encoding="utf-8", errors="replace", backlog=100)]

    async def session(self, process: asyncssh.SSHServerProcess) -> None:
        user, src = process.get_extra_info("username"), process.get_extra_info("peername")[0]
        conn = process.get_extra_info("connection") or process.channel.get_connection()
        user = user.lower()
        session = self.company.sessions.open(user, "ssh", self.host.name, src, conn.abort)
        self.host.log.syslog("auth.log", "sshd", f"pam_unix(sshd:session): session opened for user {user} by (uid=0)")
        code = 0
        try:
            if process.command:
                shell = LinuxShell(self.company, self.host, user, src)
                stdin = ""
                if not process.stdin.at_eof():
                    try:
                        stdin = await asyncio.wait_for(process.stdin.read(), 0.3)
                    except (asyncio.TimeoutError, asyncssh.Error):
                        pass
                try:
                    result = await shell.execute(process.command, stdin)
                    process.stdout.write(result.out)
                    process.stderr.write(result.err)
                    code = result.code
                except ShellExit:
                    pass
            else:
                io = ProcessIO(process)
                io.session = session
                await io.write(self.host.vfs.read_text("/etc/motd") if self.host.vfs.exists("/etc/motd") else "")
                await LinuxShell(self.company, self.host, user, src, io).interact()
        except (asyncssh.Error, OSError):
            pass
        finally:
            session.close = None
            self.company.sessions.end(session)
            self.host.log.syslog("auth.log", "sshd", f"pam_unix(sshd:session): session closed for user {user}")
        process.exit(code)
