"""Hands on the company's real interfaces, for people and for intruders alike.

A `Lab` is a company of its own on a spare address range. A `Place` is somewhere a
person can act from: a workstation, an internet address, or the far end of a VPN
tunnel. Everything goes over the real protocols, so the hosts write their real logs.
"""
from __future__ import annotations

import asyncio
import base64
import contextlib
import ftplib
import io
import json
import random
from pathlib import Path
from urllib.parse import quote, urlencode

import aiohttp
import asyncssh

from ...company.core import clients
from ...company.core.eventloop import CompanyLoop, quiet_disconnects
from ...company.core.fabric import NetError
from ...company.core.outside import vpn_dial
from ...company.core.settings import Settings
from ...company.runtime import Company, wipe_state
from . import clock

PROBLEMS = (NetError, clients.PgError, asyncssh.Error, OSError, asyncio.TimeoutError, asyncio.IncompleteReadError,
            KeyError, ValueError, ftplib.Error, EOFError, aiohttp.ClientError)


def exhausted(problem: BaseException | None) -> bool:
    """Did Windows run out of free ports (error 52), rather than the company refuse?"""
    while problem:
        if getattr(problem, "winerror", None) == 52 or getattr(problem, "errno", None) == 22:
            return True
        problem = getattr(problem, "os_error", None) or problem.__context__
    return False


class Tunnel:
    """Dials company hosts through the VPN, as `net` for the protocol clients."""

    def __init__(self, fabric, outside: str, details: dict) -> None:
        self.fabric, self.outside, self.details = fabric, outside, details
        self.domain = fabric.domain

    async def connect(self, src: str, dst: str, port: int, limit: int = 2 ** 20, ssl=None):
        reader, writer = await vpn_dial(self.fabric, self.outside, self.details, dst.split(".")[0] if dst[0].isalpha() else dst, port)
        if ssl:
            await writer.start_tls(ssl)
        return reader, writer


class Place:
    """Somewhere to act from. Failed actions raise one of PROBLEMS; `quiet` ignores them."""

    def __init__(self, lab: "Lab", src: str, net=None, agent: str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Firefox/133.0") -> None:
        self.lab, self.src, self.net, self.agent = lab, src, net or lab.company.fabric, agent
        self.vpn_cookie = ""

    # -- web ---------------------------------------------------------------------------
    async def http(self, method: str, url: str, body: bytes = b"", cookie: str = "", **headers) -> clients.Response:
        """`url` like 'https://intra01/hr'. Extra keyword arguments become headers (X_API_Key='...')."""
        self.lab.think()
        sent = {"User-Agent": self.agent, **{k.replace("_", "-"): v for k, v in headers.items()}}
        if cookie:
            sent["Cookie"] = cookie
        return await clients.http(self.net, self.src, method, url, sent, body)

    async def get(self, url: str, cookie: str = "", **headers) -> clients.Response:
        return await self.http("GET", url, b"", cookie, **headers)

    async def form(self, url: str, fields: dict, cookie: str = "") -> clients.Response:
        return await self.http("POST", url, urlencode(fields).encode(), cookie, Content_Type="application/x-www-form-urlencoded")

    async def login(self, host: str, user: str, password: str | None = None, code: str | None = "auto") -> str:
        """Staff login on intra01, erp01, mail01, rdgw01, fw01 or vpn01. Returns the cookie, '' if refused.
        `code=None` leaves the one-time code out."""
        service = {"intra01": "intranet", "erp01": "erp", "mail01": "webmail", "rdgw01": "rdweb", "fw01": "fwadmin", "vpn01": "vpn"}[host]
        fields = {"username": user, "password": self.lab.password(user) if password is None else password}
        if code == "auto":
            code = self.lab.code_for(user, service)
        if code:
            fields["code"] = code
        reply = await self.form(f"https://{host}/login", fields)
        return "session=" + reply.cookies()["session"] if reply.status == 302 and "session" in reply.cookies() else ""

    async def upload(self, cookie: str, name: str, content: bytes) -> clients.Response:
        """Upload a document on the intranet."""
        edge = "----dobermann"
        body = (f'--{edge}\r\nContent-Disposition: form-data; name="file"; filename="{name}"\r\n'
                "Content-Type: application/octet-stream\r\n\r\n").encode() + content + f"\r\n--{edge}--\r\n".encode()
        return await self.http("POST", "https://intra01/documents", body, cookie, Content_Type=f"multipart/form-data; boundary={edge}")

    async def api_token(self, email: str, password: str) -> str:
        reply = await self.http("POST", "https://api01/v1/token", json.dumps({"email": email, "password": password}).encode(), Content_Type="application/json")
        return json.loads(reply.text).get("token", "") if reply.status == 200 else ""

    async def portal_login(self, email: str, password: str) -> str:
        reply = await self.form("https://web01/portal/login", {"email": email, "password": password})
        return "portal=" + reply.cookies()["portal"] if "portal" in reply.cookies() else ""

    # -- files, data, mail, print ----------------------------------------------------------
    @contextlib.asynccontextmanager
    async def share(self, user: str, password: str | None = None):
        link = await clients.smb_connect(self.net, self.src, "files01", user, self.lab.password(user) if password is None else password)
        try:
            yield Share(link, self.lab)
        finally:
            link.close()

    async def sql(self, user: str, database: str, query: str, password: str | None = None, app: str = "psql") -> list[dict]:
        self.lab.think()
        found = await clients.pg_query(self.net, self.src, "db01", user, self.lab.password(user) if password is None else password, database, query, app)
        return found[0].dicts() if found else []

    async def redis(self, *args: str):
        self.lab.think()
        return await clients.redis(self.net, self.src, "cache01", *args)

    async def mail(self, sender: str, to: list[str], subject: str, body: str, login: tuple[str, str] | None = None) -> str:
        """Straight to port 25 of mail01."""
        self.lab.think()
        return await clients.send_mail(self.net, self.src, "mail01", sender, to, subject, body, login)

    async def webmail(self, cookie: str, to: str, subject: str, body: str) -> clients.Response:
        return await self.form("https://mail01/compose", {"to": to, "subject": subject, "body": body}, cookie)

    async def print(self, data: bytes) -> None:
        self.lab.think()
        _, writer = await self.net.connect(self.src, "prn01", 9100)
        writer.write(data)
        await writer.drain()
        writer.close()
        await writer.wait_closed()

    async def probe(self, host: str, port: int) -> bool:
        """Try one TCP connection, as a port scanner does."""
        self.lab.think()
        try:
            _, writer = await self.net.connect(self.src, host, port)
        except PROBLEMS:
            return False
        writer.close()
        return True

    async def dns(self, name: str, kind: str = "A") -> list[str]:
        self.lab.think()
        return await clients.dns_lookup(self.lab.company.fabric, self.src, name, kind)

    async def ftp(self, user: str = "anonymous", password: str = "guest@", *steps: tuple) -> list:
        """Steps: ('list', path), ('get', path), ('put', path, bytes), ('delete', path). Not through a VPN."""
        self.lab.think()
        def work() -> list:
            client, results = ftplib.FTP(timeout=8, source_address=(self.src, 0)), []
            client.connect(self.lab.ip("files01"), 21)
            try:
                client.login(user, password)
                for verb, path, *rest in steps:
                    try:
                        if verb == "list":
                            results.append(client.nlst(path))
                        elif verb == "get":
                            data = io.BytesIO()
                            client.retrbinary(f"RETR {path}", data.write)
                            results.append(data.getvalue())
                        elif verb == "put":
                            results.append(client.storbinary(f"STOR {path}", io.BytesIO(rest[0])))
                        else:
                            results.append(client.delete(path))
                    except ftplib.Error as problem:
                        results.append(problem)
                client.quit()
            finally:
                client.close()
            return results
        return await asyncio.to_thread(work)

    async def ldap(self, user: str = "", password: str | None = None, query: str = "(objectClass=person)", base: str = "") -> int:
        """Bind (anonymously if no user) and search. Returns the number of entries, -1 if refused. Not through a VPN."""
        self.lab.think()
        import ldap3
        root = ",".join(f"dc={p}" for p in self.lab.company.domain.split("."))

        def work() -> int:
            server = ldap3.Server(self.lab.ip("dc01"), get_info=ldap3.NONE)
            link = ldap3.Connection(server, f"uid={user},ou=People,{root}" if user else None,
                                    (self.lab.password(user) if password is None else password) if user else None, source_address=self.src, receive_timeout=8)
            if not link.bind():
                return -1
            link.search(base or root, query, attributes=["*"])
            count = len(link.entries)
            link.unbind()
            return count
        return await asyncio.to_thread(work)

    # -- command lines -----------------------------------------------------------------------
    async def ssh(self, host: str, user: str, *commands: str, password: str | None = None, key: str = "", stdin: str = "") -> list[str]:
        """One login, then each command in turn. Administrators' one-time codes are added.
        For sudo use 'sudo -S <command>': the account's password is then given on standard input."""
        lab = self.lab
        secret = lab.password(user) if password is None and not key and user in lab.company.credentials else password or ""
        code = lab.code_for(user, "ssh") if password is None else ""
        keys = [asyncssh.import_private_key(key)] if key else None
        reader_writer = {} if isinstance(self.net, Tunnel) else {"local_addr": (self.src, 0)}
        if isinstance(self.net, Tunnel):
            reader, writer = await self.net.connect(self.src, host, 22)
            port, relay = await _bridge(reader, writer)
            target = ("127.0.0.1", port)
        else:
            target, relay = (self.net.target(self.src, host, 22), 22), None
        results = []
        try:
            async with asyncssh.connect(target[0], target[1], username=user, password=None if key else secret + (code or ""), client_keys=keys, known_hosts=None,
                                        config=None, agent_path=None, connect_timeout=10, login_timeout=20,
                                        preferred_auth="publickey" if key else "password", **reader_writer) as link:
                for command in commands:
                    lab.think()
                    given = stdin or (secret + "\n" if "sudo -S" in command else "")
                    done = await asyncio.wait_for(link.run(command, input=given), 20)
                    results.append((done.stdout or "") + (done.stderr or ""))
        finally:
            if relay:
                relay.close()
        return results

    async def telnet(self, host: str, user: str, *commands: str, password: str | None = None) -> str:
        """Log in to fw01 or sw01 and type each line."""
        reader, writer = await self.net.connect(self.src, host, 23)
        secret = self.lab.password(user) if password is None else password
        code = self.lab.code_for(user, "telnet") if password is None else ""

        async def until(*marks: str) -> str:
            text = ""
            while not any(m in text for m in marks):
                data = await asyncio.wait_for(reader.read(4096), 5)
                if not data:
                    break
                text += data.decode("latin-1")
            return text
        seen = ""
        try:
            for value, *marks in ((user, "Username: "), (secret + (code or ""), "Password: ")):
                seen += await until(*marks)
                writer.write(value.encode() + b"\r\n")
            seen += await until("# ", "failed", "code: ")
            for line in commands:
                self.lab.think()
                writer.write(line.encode() + b"\r\n")
                seen += await until("# ")
        finally:
            writer.close()
        return seen

    @contextlib.asynccontextmanager
    async def desktop(self, host: str, user: str, password: str | None = None):
        """A workstation through the browser gateway on rdgw01: yields `await run(command)`."""
        cookie = await self.login("rdgw01", user, password)
        if not cookie:
            raise NetError("the gateway refused the login")
        await self.get(f"https://rdgw01/desktop/{host}", cookie)
        tls = clients.trusting_context()
        base = f"https://{self.lab.ip('rdgw01')}"
        code = self.lab.code_for(user, "rdp")
        async with aiohttp.ClientSession(connector=aiohttp.TCPConnector(local_addr=(self.src, 0), ssl=tls)) as web:
            async with web.ws_connect(f"{base}/ws/{host}" + (f"?code={code}" if code else ""), headers={"Cookie": cookie, "User-Agent": self.agent}) as socket:
                first = await socket.receive_json(timeout=10)
                if first.get("error"):
                    raise NetError(first["error"])

                async def run(command: str) -> str:
                    self.lab.think()
                    await socket.send_json({"id": 1, "op": "run", "command": command})
                    answer = await socket.receive_json(timeout=20)
                    return answer.get("out", "") + answer.get("error", "")
                yield run

    # -- remote access ---------------------------------------------------------------------------
    @contextlib.asynccontextmanager
    async def vpn(self, user: str, password: str | None = None, prompted: bool = False):
        """Log in on the VPN page and yield a Place inside the tunnel."""
        if prompted:
            await self.login("vpn01", user, password, code=None)
        cookie = await self.login("vpn01", user, password)
        if not cookie:
            raise NetError("the VPN refused the login")
        details = json.loads((await self.get("https://vpn01/", cookie, Accept="application/json")).text)
        try:
            yield Place(self.lab, details["pool_ip"], Tunnel(self.lab.company.fabric, self.src, details), self.agent)
        finally:
            await self.get("https://vpn01/logout", cookie)


class Share:
    def __init__(self, link, lab: "Lab") -> None:
        self.link, self.lab = link, lab

    async def shares(self) -> list[str]:
        self.lab.think()
        return (await self.link.ask(op="shares"))["shares"]

    async def list(self, share: str, path: str = "") -> list[dict]:
        self.lab.think()
        return (await self.link.ask(op="list", share=share, path=path))["entries"]

    async def read(self, share: str, path: str) -> bytes:
        self.lab.think()
        return base64.b64decode((await self.link.ask(op="read", share=share, path=path))["data"])

    async def write(self, share: str, path: str, data: bytes) -> None:
        self.lab.think()
        await self.link.ask(op="write", share=share, path=path, data=base64.b64encode(data).decode())

    async def delete(self, share: str, path: str) -> None:
        self.lab.think()
        await self.link.ask(op="delete", share=share, path=path)


async def _bridge(reader, writer):
    """asyncssh dials addresses itself, so give it a local port that leads into the tunnel."""
    async def pump(source, sink) -> None:
        with contextlib.suppress(OSError):
            while data := await source.read(65536):
                sink.write(data)
                await sink.drain()
        sink.close()

    async def serve(local_reader, local_writer) -> None:
        await asyncio.gather(pump(local_reader, writer), pump(reader, local_writer), return_exceptions=True)
    server = await asyncio.start_server(serve, "127.0.0.1", 0)
    return server.sockets[0].getsockname()[1], server


class Lab:
    """A company of its own. `number` picks the address range, so several can run side by side."""

    def __init__(self, number: int, state: Path, activity: bool = False, rate: float = 1.0, seed: int = 0) -> None:
        self.rng = random.Random(seed)
        self.state = Path(state)
        wipe_state(self.state)
        self.settings = Settings(prefix=f"127.{170 + number}", internet=f"127.{210 + number}", state=self.state,
                                 console_port=19300 + number, activity=activity, activity_rate=rate)
        self.company: Company | None = None
        self.on_pause = None                                    # set by a recorder that wants to collect mid-way
        self.tempo = 0.0                                        # average seconds between two actions; needs clock.install()

    def think(self) -> None:
        if self.tempo:
            clock.advance(self.rng.expovariate(1 / self.tempo))

    async def pause(self) -> None:
        """A moment passes: a collector that is listening can catch up."""
        if self.on_pause:
            self.on_pause()
        await asyncio.sleep(0)

    async def __aenter__(self) -> "Lab":
        self.company = Company(self.settings)
        await self.company.start()
        return self

    async def __aexit__(self, *_) -> None:
        await self.company.stop()

    # -- who and where ----------------------------------------------------------------------------
    def ip(self, host: str) -> str:
        return self.company.hosts[host].ip

    def at(self, host: str, **more) -> Place:
        """On a company machine, e.g. at('ws-fin-03')."""
        return Place(self, self.ip(host), **more)

    def desk(self, user: str) -> Place:
        """At this employee's own workstation. Administrator accounts sit at their owner's."""
        return self.at(self.company.directory.users[user.removeprefix("adm-")].workstation)

    def outside(self, **more) -> Place:
        """A random address on the internet."""
        return Place(self, f"{self.settings.internet}.{self.rng.randint(1, 250)}.{self.rng.randint(1, 250)}", **more)

    def password(self, user: str) -> str:
        return self.company.credentials[user]["password"]

    def code_for(self, user: str, service: str) -> str:
        account = self.company.directory.users.get(user)
        return self.company.policy.totp(account.totp_secret) if account and self.company.policy.mfa_required(account, service) else ""

    def staff(self, dept: str = "", role: str = "", kind: str = "employee") -> list[str]:
        """Ordinary user names; the planted oddities are left out."""
        return [u.username for u in self.company.directory.users.values()
                if u.kind == kind and u.status == "active" and u.active() and not u.locked() and (kind != "employee" or not u.never_expires)
                and not {"sales", "finance"} <= u.roles and (not dept or u.dept == dept) and (not role or role in u.roles)
                and (bool(role) or "manager" not in u.roles)]

    def someone(self, dept: str = "", role: str = "", kind: str = "employee") -> str:
        return self.rng.choice(self.staff(dept, role, kind))

    def customer(self) -> tuple[str, str]:
        """(e-mail address, password) of a portal customer."""
        email = self.rng.choice([k for k, v in self.company.credentials.items() if v["kind"] == "customer"])
        return email, self.password(email)

    def heal(self) -> None:
        """Undo lockouts and changed passwords, so that one episode does not spoil the next."""
        for user in self.company.directory.users.values():
            user.failures, user.locked_until = [], 0.0


def run(main) -> object:
    """Run a coroutine on the kind of event loop the company needs."""
    loop = CompanyLoop()
    loop.set_exception_handler(quiet_disconnects)
    try:
        asyncio.set_event_loop(loop)
        return loop.run_until_complete(main)
    finally:
        loop.close()
