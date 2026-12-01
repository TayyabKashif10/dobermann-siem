"""A machine: virtual disk, processes, logs and the services it runs."""
from __future__ import annotations

import random
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from .hostlog import HostLog
from .vfs import Vfs

if TYPE_CHECKING:
    from ..runtime import Company


class Service:
    """Base for everything that listens. Subclasses open listeners in `open`."""
    name = "service"
    program = "service"            # process name shown by ps
    run_as = "root"

    def __init__(self, company: "Company", host: "Host", ports: list[int]) -> None:
        self.company, self.host, self.ports = company, host, ports
        self.servers: list = []
        self.pid = 0

    @property
    def port(self) -> int:
        return self.ports[0]

    @property
    def running(self) -> bool:
        return bool(self.servers)

    async def open(self) -> None:
        raise NotImplementedError

    async def start(self) -> None:
        if self.running:
            return
        await self.open()
        self.pid = self.host.spawn(self.run_as, self.program, service=self.name)

    async def stop(self) -> None:
        servers, self.servers = self.servers, []
        for server in servers:
            server.close()
        self.company.fabric.drop(lambda c: c.dst == self.host.name and c.port in self.ports)
        self.host.processes.pop(self.pid, None)
        await self.closed()

    async def closed(self) -> None:
        """Hook for subclasses with more to clean up."""


@dataclass
class Process:
    pid: int
    user: str
    command: str
    service: str = ""
    started: float = field(default_factory=time.time)


class Host:
    def __init__(self, name: str, ip: str, zone: str, os: str, role: str, vfs: Vfs, log: HostLog) -> None:
        self.name, self.ip, self.zone, self.os, self.role = name, ip, zone, os, role
        self.vfs, self.log = vfs, log
        self.owner = ""                         # employee, for workstations
        self.services: dict[str, Service] = {}
        self.processes: dict[int, Process] = {}
        self.running = False
        self.booted = 0.0
        self._next_pid = random.randint(300, 900)

    def spawn(self, user: str, command: str, service: str = "") -> int:
        self._next_pid += random.randint(1, 9)
        self.processes[self._next_pid] = Process(self._next_pid, user, command, service)
        return self._next_pid

    async def start(self) -> None:
        if self.running:
            return
        self.booted, self.running = time.time(), True
        self.processes.clear()
        base = {"linux": [("root", "/sbin/init"), ("root", "/usr/sbin/cron -f"), ("root", "/usr/sbin/rsyslogd -n")],
                "windows": [("SYSTEM", "System"), ("SYSTEM", "services.exe"), ("SYSTEM", "lsass.exe"), ("SYSTEM", "svchost.exe")],
                "device": [("root", "kernel")]}[self.os]
        for user, command in base:
            self.spawn(user, command)
        for service in self.services.values():
            await service.start()

    async def stop(self) -> None:
        self.running = False
        for service in self.services.values():
            await service.stop()
        self.processes.clear()
