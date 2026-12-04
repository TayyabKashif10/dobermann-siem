"""Builds the company from its inventory and runs it."""
from __future__ import annotations

import asyncio
import json
import shutil
import time
from pathlib import Path

import yaml

from .containment import Containment
from .core.directory import AuthResult, Directory
from .core.fabric import RULES_FILE, Fabric
from .core.host import Host
from .core.hostlog import HostLog
from .core.policy import Finding, PolicyEngine
from .core.sessions import Sessions
from .core.settings import PACKAGE, Settings
from .core.vfs import Vfs

MARKER = "dobermann-state.json"
FTP_PASSIVE = range(30000, 30010)


def load_inventory() -> dict:
    return yaml.safe_load((PACKAGE / "company.yaml").read_text("utf-8"))


def wipe_state(state: Path) -> None:
    """Delete a state folder, but only one that this program made."""
    if not state.exists():
        return
    if not (state / MARKER).exists():
        if any(state.iterdir()):
            raise RuntimeError(f"{state} was not created by Dobermann; not deleting it")
        return
    shutil.rmtree(state)


class Company:
    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or Settings()
        self.inventory = load_inventory()
        self.name: str = self.inventory["company"]["name"]
        self.domain: str = self.inventory["company"]["domain"]
        self.state = self.settings.state
        fresh = not (self.state / MARKER).exists()
        self.state.mkdir(parents=True, exist_ok=True)
        self.policy = PolicyEngine(PACKAGE / "policies.yaml")
        self.fabric = Fabric(self.settings, self.inventory)
        self.directory = Directory(self.state / "directory.db", self.policy)
        self.sessions = Sessions(self.policy.auth["idle_timeout_minutes"] * 60)
        self.hosts: dict[str, Host] = {}
        self.credentials: dict[str, dict] = {}
        self.started = 0.0
        self.activity = None
        self.console = None
        self._sweeper: asyncio.Task | None = None

        from . import seed
        if fresh:
            seed.people(self)
        self._build_hosts()
        if fresh:
            seed.disks(self)
            (self.state / MARKER).write_text(json.dumps({"created": time.time()}), "utf-8")
        self.credentials = json.loads((self.state / "credentials.json").read_text("utf-8"))
        self._wire()
        self.containment = Containment(self)

    # -- construction ----------------------------------------------------------
    def _build_hosts(self) -> None:
        from .services import SERVICES
        prefix = self.settings.prefix
        specs = {name: dict(spec) for name, spec in self.inventory["hosts"].items()}
        ws = self.inventory["workstations"]
        zone_octet = self.inventory["zones"][ws["zone"]]["net"].split(".")[0]
        staff = sorted((u for u in self.directory.users.values() if u.workstation), key=lambda u: u.uid)
        for index, user in enumerate(staff):
            specs[user.workstation] = {"zone": ws["zone"], "ip": f"{zone_octet}.{ws['first_ip'] + index}", "os": ws["os"],
                                       "role": f"Desktop of {user.name}", "services": ws["services"], "owner": user.username}
        for name, spec in specs.items():
            ip = f"{prefix}.{spec['ip']}"
            windows = spec["os"] == "windows"
            vfs = Vfs(self.state / "hosts" / name, self.state / "meta" / f"{name}.json", windows)
            log = HostLog(name, vfs, self.policy.data["logging"]["retention_days"])
            host = Host(name, ip, spec["zone"], spec["os"], spec["role"], vfs, log)
            host.owner = spec.get("owner", "")
            ports: set[int] = set()
            for key, value in spec["services"].items():
                listed = value if isinstance(value, list) else [value]
                host.services[key] = SERVICES[key](self, host, listed)
                ports.update(listed)
                if key == "ftp":
                    ports.update(FTP_PASSIVE)
            self.fabric.register(name, ip, ports)
            self.hosts[name] = host

    def _wire(self) -> None:
        firewall, dc = self.hosts["fw01"], self.hosts["dc01"]
        if firewall.vfs.exists(RULES_FILE):
            self.fabric.load_rules(firewall.vfs.read_text(RULES_FILE))

        def on_decision(ok: bool, src: str, host: str, port: int, why: str) -> None:
            proto, _, reason = why.partition(" ")
            firewall.log.syslog("firewall.log", "filterd", f"{'ACCEPT' if ok else 'DROP'} IN={self.fabric.zone(src)} "
                                f"OUT={self.hosts[host].zone} SRC={src} DST={self.hosts[host].ip} PROTO={proto.upper()} DPT={port} REASON=\"{reason}\"")

        def on_auth(username: str, service: str, resource: str, src: str, result: AuthResult) -> None:
            dc.log.syslog("directory.log", "authd", f"result={'success' if result.ok else 'failure'} user={username!r} "
                          f"service={service} resource={resource} src={src} reason=\"{result.reason}\"")
            if result.locked_now:
                dc.log.syslog("directory.log", "authd", f"account locked user={result.user.username} src={src}")

        def on_revoke(username: str, why: str) -> None:
            ended = self.sessions.end_user(username)
            dc.log.syslog("directory.log", "authd", f"access revoked user={username} reason=\"{why}\" sessions_ended={ended}")

        self.fabric.on_decision = on_decision
        self.directory.on_auth.append(on_auth)
        self.directory.on_revoke.append(on_revoke)

    # -- running -----------------------------------------------------------------
    async def start(self) -> None:
        self.started = time.time()
        if self.console is None:
            from .console.server import Console
            self.console = Console(self)
        await self.console.start()
        for host in self.hosts.values():
            for service in host.services:
                for file in self.policy.data["logging"]["required"].get(service, []):
                    if not host.vfs.exists(f"{host.log.folder}/{file}"):
                        host.vfs.write(f"{host.log.folder}/{file}", "", mode=0o640)
        await asyncio.gather(*(host.start() for host in self.hosts.values()))
        self._write_address_book()
        self._sweeper = asyncio.create_task(self._sweep())
        if self.settings.activity:
            from .activity import Activity
            self.activity = Activity(self)
            self.activity.start()

    def _write_address_book(self) -> None:
        """Lets command line tools in other processes find the hosts."""
        book = {"domain": self.domain, "prefix": self.settings.prefix, "internet": self.settings.internet, "console": self.settings.console_port,
                "hosts": {h.name: {"ip": h.ip, "ports": sorted(self.fabric.ports_of[h.name]), "owner": h.owner, "role": h.role} for h in self.hosts.values()}}
        (self.state / "hosts.json").write_text(json.dumps(book, indent=1), "utf-8")

    async def stop(self) -> None:
        if self._sweeper:
            self._sweeper.cancel()
        if self.activity:
            await self.activity.stop()
        if self.console:
            await self.console.stop()
        for host in self.hosts.values():
            await host.stop()
        tasks = list(self.fabric.tasks)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        await asyncio.sleep(0.05)
        self.directory.close()

    async def _sweep(self) -> None:
        while True:
            await asyncio.sleep(5)
            self.sessions.sweep()

    async def start_host(self, name: str) -> None:
        self.fabric.down.discard(name)
        await self.hosts[name].start()

    async def stop_host(self, name: str) -> None:
        host = self.hosts[name]
        self.fabric.down.add(name)
        self.sessions.end_host(name)
        await host.stop()
        self.fabric.drop(lambda c: c.src == host.ip)

    def save_rules(self) -> None:
        self.hosts["fw01"].vfs.write(RULES_FILE, self.fabric.dump_rules(), owner="root", mode=0o600)

    # -- compliance ----------------------------------------------------------------
    def audit(self) -> list[Finding]:
        return self.policy.audit(self.directory, self._configuration_findings())

    def _configuration_findings(self) -> list[Finding]:
        """Read each host's own configuration files and compare them with policy."""
        found = []
        files, cache, switch, backup, jump = (self.hosts[n].vfs for n in ("files01", "cache01", "sw01", "backup01", "jump01"))

        def text(vfs: Vfs, path: str) -> str:
            return vfs.read_text(path) if vfs.exists(path) else ""

        if "anonymous_enable=YES" in text(files, "/etc/vsftpd.conf"):
            found.append(Finding("anonymous-ftp", "files01", "FTP accepts logins without an account", "IS-01"))
        if not any(line.startswith("requirepass ") for line in text(cache, "/etc/redis/redis.conf").splitlines()):
            found.append(Finding("open-cache", "cache01", "Redis accepts commands without a password", "IS-01"))
        if '"admin": "admin"' in text(switch, "/config/local-users.json"):
            found.append(Finding("default-password", "sw01", "the factory admin login still works", "IS-05"))
        if "NOPASSWD" in text(backup, "/etc/sudoers.d/backup"):
            found.append(Finding("broad-sudo", "backup01", "svc_backup may read any file as root without a password", "IS-04"))
        key = "/opt/scripts/backup/id_backup"
        if jump.exists(key) and jump.stat(key).mode & 0o004:
            found.append(Finding("exposed-key", "jump01", f"private key {key} is readable by everyone", "IS-04"))
        for path, entry in files.walk("/srv/shares"):
            if not entry.is_dir and entry.name.endswith((".txt", ".md", ".sh", ".cfg")) and "password:" in files.read_text(path).lower():
                found.append(Finding("password-in-file", path.removeprefix("/srv/shares/"), "a password is stored in a shared document", "IS-07"))
        for host in self.hosts.values():
            for service in host.services:
                for file in self.policy.data["logging"]["required"].get(service, []):
                    if not host.vfs.exists(f"{host.log.folder}/{file}"):
                        found.append(Finding("log-missing", host.name, f"{host.log.folder}/{file} is gone", "IS-06"))
        return found
