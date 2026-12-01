"""FTP on the file server, including the anonymous area that should not be there."""
from __future__ import annotations

import asyncio
import posixpath
import time

from ..core.host import Service
from ..core.vfs import MAX_FILE, VfsError

PASSIVE = range(30000, 30010)


class FtpService(Service):
    name, program = "ftp", "/usr/sbin/vsftpd /etc/vsftpd.conf"

    async def open(self) -> None:
        self.busy: set[int] = set()
        self.servers = [await self.company.fabric.listen_stream(self.host.name, self.port, self.serve)]

    async def serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await FtpSession(self, reader, writer).run()


class FtpSession:
    def __init__(self, service: FtpService, reader, writer) -> None:
        self.service, self.reader, self.writer = service, reader, writer
        self.company, self.host, self.vfs = service.company, service.host, service.host.vfs
        self.src = writer.get_extra_info("peername")[0]
        self.name, self.user, self.anonymous, self.cwd = "", None, False, "/"
        self.passive: asyncio.AbstractServer | None = None
        self.passive_port = 0
        self.data: asyncio.Future | None = None
        self.rename = ""

    def say(self, code: int, text: str) -> None:
        self.writer.write(f"{code} {text}\r\n".encode())

    def log(self, text: str) -> None:
        self.host.log.syslog("vsftpd.log", "vsftpd", f"[{self.name or '-'}] {text}: Client \"{self.src}\"")

    # -- what this login may see ------------------------------------------------------
    def locate(self, name: str, want: str) -> str:
        """Client path to a path on the server's disk, after the policy check."""
        path = posixpath.normpath("/" + posixpath.join(self.cwd, name).lstrip("/"))
        if self.anonymous:
            if want == "write" and not path.startswith("/incoming/"):
                raise VfsError("Permission denied")
            return "/srv/ftp" + path.rstrip("/")
        share = path.strip("/").split("/")[0]
        if not share:
            if want == "write":
                raise VfsError("Permission denied")
            return "/srv/shares"
        if share not in self.company.policy.data["classification"]["shares"] or not self.company.policy.authorize(self.user, f"share.{want}", share):
            raise VfsError("Permission denied")
        return "/srv/shares" + path

    async def run(self) -> None:
        self.say(220, f"{self.host.name} FTP server ready")
        session = None
        try:
            while line := await asyncio.wait_for(self.reader.readline(), self.company.policy.auth["idle_timeout_minutes"] * 60):
                command, _, argument = line.decode("utf-8", "replace").strip().partition(" ")
                command = command.upper()
                if command == "QUIT":
                    self.say(221, "Goodbye")
                    await self.writer.drain()
                    return
                handler = getattr(self, "do_" + command.lower(), None)
                if handler is None:
                    self.say(502, "Command not implemented")
                elif command not in ("USER", "PASS", "SYST", "FEAT", "OPTS", "NOOP") and not (self.user or self.anonymous):
                    self.say(530, "Please login with USER and PASS")
                else:
                    try:
                        await handler(argument)
                    except VfsError as problem:
                        self.say(550, str(problem).rpartition(": ")[2])
                if session is None and (self.user or self.anonymous):
                    session = self.company.sessions.open(self.user.username if self.user else "anonymous", "ftp", self.host.name, self.src, self.writer.close)
                if session:
                    session.seen = time.time()
                await self.writer.drain()
        finally:
            self.close_passive()
            if session:
                session.close = None
                self.company.sessions.end(session)

    # -- login -----------------------------------------------------------------------------
    async def do_user(self, name):
        self.name, self.user, self.anonymous = name, None, False
        self.say(331, "Please specify the password")

    async def do_pass(self, password):
        if self.name.lower() in ("anonymous", "ftp"):
            allowed = "anonymous_enable=YES" in (self.vfs.read_text("/etc/vsftpd.conf") if self.vfs.exists("/etc/vsftpd.conf") else "")
            self.anonymous = allowed
        else:
            result = self.company.directory.authenticate(self.name, password, "ftp", self.host.name, self.src)
            self.user = result.user if result.ok else None
        good = bool(self.anonymous or self.user)
        self.log("OK LOGIN" if good else "FAIL LOGIN")
        self.say(230, "Login successful") if good else self.say(530, "Login incorrect")

    async def do_syst(self, _):
        self.say(215, "UNIX Type: L8")

    async def do_feat(self, _):
        self.writer.write(b"211-Features:\r\n EPSV\r\n PASV\r\n SIZE\r\n UTF8\r\n211 End\r\n")

    async def do_noop(self, _):
        self.say(200, "OK")

    do_opts = do_type = do_mode = do_stru = do_noop

    # -- folders ------------------------------------------------------------------------------
    async def do_pwd(self, _):
        self.say(257, f'"{self.cwd}"')

    async def do_cwd(self, name):
        if not self.vfs.is_dir(self.locate(name, "read")):
            raise VfsError("Failed to change directory")
        self.cwd = posixpath.normpath("/" + posixpath.join(self.cwd, name).lstrip("/"))
        self.say(250, "Directory successfully changed")

    async def do_cdup(self, _):
        await self.do_cwd("..")

    async def do_mkd(self, name):
        self.vfs.mkdir(self.locate(name, "write"))
        self.say(257, "Created")

    async def do_dele(self, name):
        self.vfs.remove(self.locate(name, "write"))
        self.log(f'OK DELETE "{name}"')
        self.say(250, "Delete operation successful")

    async def do_rmd(self, name):
        self.vfs.remove(self.locate(name, "write"), recursive=True)
        self.say(250, "Remove directory operation successful")

    async def do_rnfr(self, name):
        self.rename = self.locate(name, "write")
        self.vfs.stat(self.rename)
        self.say(350, "Ready for RNTO")

    async def do_rnto(self, name):
        self.vfs.write(self.locate(name, "write"), self.vfs.read(self.rename))
        self.vfs.remove(self.rename)
        self.say(250, "Rename successful")

    async def do_size(self, name):
        self.say(213, str(self.vfs.stat(self.locate(name, "read")).size))

    # -- transfers --------------------------------------------------------------------------------
    def close_passive(self) -> None:
        if self.passive:
            self.passive.close()
            self.service.busy.discard(self.passive_port)
            self.passive = None

    async def open_passive(self) -> int:
        self.close_passive()
        future = self.data = asyncio.get_running_loop().create_future()

        async def arrived(reader, writer) -> None:
            if future.done() or writer.get_extra_info("peername")[0] != self.src:
                return
            future.set_result((reader, writer))
            await writer.wait_closed()

        for port in PASSIVE:
            if port not in self.service.busy:
                try:
                    self.passive = await self.company.fabric.listen_stream(self.host.name, port, arrived)
                except OSError:
                    continue
                self.service.busy.add(port)
                self.passive_port = port
                return port
        raise VfsError("No free data port")

    async def do_pasv(self, _):
        port = await self.open_passive()
        self.say(227, f"Entering Passive Mode ({self.host.ip.replace('.', ',')},{port >> 8},{port & 255})")

    async def do_epsv(self, _):
        self.say(229, f"Entering Extended Passive Mode (|||{await self.open_passive()}|)")

    async def transfer(self, send: bytes | None) -> bytes:
        if self.data is None:
            self.say(425, "Use PASV first")
            return b""
        self.say(150, "Opening data connection")
        await self.writer.drain()
        try:
            reader, writer = await asyncio.wait_for(self.data, 15)
            received = b""
            if send is None:
                while chunk := await reader.read(65536):
                    received += chunk
                    if len(received) > MAX_FILE:
                        raise VfsError("File too large")
            else:
                writer.write(send)
                await writer.drain()
            writer.close()
            self.say(226, "Transfer complete")
            return received
        except asyncio.TimeoutError:
            self.say(425, "Failed to establish connection")
            return b""
        finally:
            self.data = None
            self.close_passive()

    def _entries(self, name: str):
        path = self.locate(name if not name.startswith("-") else "", "read")
        entries = self.vfs.list(path)
        if not self.anonymous and path == "/srv/shares":
            entries = [e for e in entries if self.company.policy.authorize(self.user, "share.read", e.name, quiet=True)]
        return entries

    async def do_list(self, name):
        rows = [f"{'d' if e.is_dir else '-'}rw-r--r--    1 ftp      ftp      {e.size:>10} {time.strftime('%b %d %H:%M', time.localtime(e.mtime))} {e.name}\r\n" for e in self._entries(name)]
        await self.transfer("".join(rows).encode())

    async def do_nlst(self, name):
        await self.transfer("".join(e.name + "\r\n" for e in self._entries(name)).encode())

    async def do_retr(self, name):
        data = self.vfs.read(self.locate(name, "read"))
        await self.transfer(data)
        self.log(f'OK DOWNLOAD "{posixpath.join(self.cwd, name)}", {len(data)} bytes')

    async def do_stor(self, name):
        path = self.locate(name, "write")
        self.vfs.real(path)
        data = await self.transfer(None)
        self.vfs.write(path, data)
        self.log(f'OK UPLOAD "{posixpath.join(self.cwd, name)}", {len(data)} bytes')
