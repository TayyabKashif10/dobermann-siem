"""The company network. Every listener and every internal connection goes through here."""
from __future__ import annotations

import asyncio
import ipaddress
import json
import socket
import threading
import time
from asyncio.sslproto import SSLProtocol
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable

from .settings import OPERATOR_IP, Settings, require_loopback

StreamHandler = Callable[[asyncio.StreamReader, asyncio.StreamWriter], Awaitable[None]]
RULES_FILE = "/etc/firewall/rules.json"
CONTAINED = "cut off by the SIEM"          # the reason the firewall logs; the SIEM knows it by this


class NetError(OSError):
    """A connection problem worded for the person at the simulated keyboard."""


@dataclass
class Rule:
    src: str                 # zone name, host name or "any"
    dst: str
    ports: list[int] | str   # list of ports or "any"
    action: str = "permit"
    note: str = ""

    def as_dict(self) -> dict:
        return {"src": self.src, "dst": self.dst, "ports": self.ports, "action": self.action, "note": self.note}


@dataclass
class Connection:
    src: str
    dst: str
    port: int
    close: Callable[[], Any]
    is_open: Callable[[], bool]
    since: float = field(default_factory=time.time)


class _Gate(asyncio.Protocol):
    """Applies the firewall, then hands the transport to the real protocol.
    TLS starts only after the firewall has said yes."""

    def __init__(self, fabric: "Fabric", host: str, port: int, factory: Callable[[], asyncio.BaseProtocol], ssl=None) -> None:
        self.fabric, self.host, self.port, self.factory, self.ssl = fabric, host, port, factory, ssl

    def connection_made(self, transport) -> None:
        peer = transport.get_extra_info("peername")
        src = peer[0] if peer else "0.0.0.0"
        if not self.fabric.admit(src, self.host, self.port, transport.abort, lambda: not transport.is_closing()):
            transport.abort()
            return
        inner = self.factory()
        if self.ssl:
            inner = SSLProtocol(asyncio.get_running_loop(), inner, self.ssl, None, server_side=True)
        transport.set_protocol(inner)
        inner.connection_made(transport)

    def data_received(self, data: bytes) -> None:
        pass


class Fabric:
    def __init__(self, settings: Settings, inventory: dict) -> None:
        self.settings = settings
        self.zones: dict[str, ipaddress.IPv4Network] = {}
        for name, zone in inventory["zones"].items():
            base = settings.internet if name == "internet" else settings.prefix
            self.zones[name] = ipaddress.ip_network(f"{base}.{zone['net']}")
        self.ip_of: dict[str, str] = {}
        self.name_of: dict[str, str] = {}
        self.ports_of: dict[str, set[int]] = {}
        self.domain: str = inventory["company"]["domain"]
        self.rules = [Rule(**r) for r in inventory["firewall"]]
        self.isolated: set[str] = set()              # hosts whose switch port is shut
        self.blocked: set[str] = set()               # source addresses the SIEM cut off
        self.down: set[str] = set()                  # hosts that are powered off
        self.events: deque[dict] = deque(maxlen=400)
        self.connections: list[Connection] = []
        self.counters = {"allowed": 0, "denied": 0}
        self.on_decision: Callable[[bool, str, str, int, str], None] | None = None
        self.lock = threading.Lock()
        self.tasks: set[asyncio.Task] = set()

    # -- names and zones -----------------------------------------------------
    def register(self, name: str, ip: str, ports: set[int]) -> None:
        require_loopback(ip)
        self.ip_of[name], self.name_of[ip], self.ports_of[name] = ip, name, ports

    def zone(self, ip: str) -> str:
        if ip == OPERATOR_IP:
            return "operator"
        address = ipaddress.ip_address(ip)
        return next((name for name, net in self.zones.items() if address in net), "unknown")

    def resolve(self, target: str) -> str | None:
        """Company DNS view: a host name, FQDN or company IP, else None."""
        target = target.lower().rstrip(".")
        if target.endswith("." + self.domain):
            target = target[: -len(self.domain) - 1]
        if target in self.ip_of:
            return self.ip_of[target]
        return target if target in self.name_of else None

    # -- firewall ------------------------------------------------------------
    def permitted(self, src: str, host: str, port: int) -> tuple[bool, str]:
        zone, src_name = self.zone(src), self.name_of.get(src, "")
        if host in self.isolated or src_name in self.isolated:
            return False, "switch port shut"
        if src in self.blocked:
            return False, CONTAINED
        if zone == "operator":
            return True, "operator"
        if src_name == host:
            return True, "same host"
        dst_zone = self.zone(self.ip_of[host])
        for number, rule in enumerate(self.rules, 1):
            if (rule.src in ("any", zone, src_name) and rule.dst in ("any", dst_zone, host)
                    and (rule.ports == "any" or port in rule.ports)):
                return rule.action == "permit", f"rule {number}"
        return False, "default deny"

    def decide(self, src: str, host: str, port: int, proto: str = "tcp", quiet: bool = False) -> bool:
        ok, why = self.permitted(src, host, port)
        with self.lock:
            self.counters["allowed" if ok else "denied"] += 1
            if not quiet or not ok:
                self.events.append({"time": time.time(), "ok": ok, "src": src, "src_name": self.name_of.get(src, self.zone(src)),
                                    "dst": host, "port": port, "proto": proto, "why": why})
        if self.on_decision:
            self.on_decision(ok, src, host, port, f"{proto} {why}")
        return ok

    def admit(self, src: str, host: str, port: int, close: Callable[[], Any], is_open: Callable[[], bool]) -> bool:
        if not self.decide(src, host, port):
            return False
        if len(self.connections) > 300:
            self.live_connections()
        self.connections.append(Connection(src, host, port, close, is_open))
        return True

    def live_connections(self) -> list[Connection]:
        self.connections = [c for c in self.connections if c.is_open()]
        return self.connections

    def drop(self, matches: Callable[[Connection], bool]) -> int:
        doomed = [c for c in self.live_connections() if matches(c)]
        for connection in doomed:
            try:
                connection.close()
            except Exception:
                pass
        return len(doomed)

    def isolate(self, host: str, cut: bool) -> None:
        if cut:
            self.isolated.add(host)
            ip = self.ip_of[host]
            self.drop(lambda c: c.dst == host or c.src == ip)
        else:
            self.isolated.discard(host)

    def load_rules(self, text: str) -> None:
        self.rules = [Rule(**r) for r in json.loads(text)]

    def dump_rules(self) -> str:
        return json.dumps([r.as_dict() for r in self.rules], indent=1)

    # -- listening -----------------------------------------------------------
    async def listen(self, host: str, port: int, factory: Callable[[], asyncio.BaseProtocol], ssl=None) -> asyncio.AbstractServer:
        ip = require_loopback(self.ip_of[host])
        loop = asyncio.get_running_loop()
        return await loop.create_server(lambda: _Gate(self, host, port, factory, ssl), ip, port, backlog=256)

    async def listen_stream(self, host: str, port: int, handler: StreamHandler, limit: int = 2 ** 20) -> asyncio.AbstractServer:
        async def guarded(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            task = asyncio.current_task()
            self.tasks.add(task)
            try:
                await handler(reader, writer)
            except (OSError, EOFError, asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError,
                    asyncio.CancelledError, UnicodeError):
                pass
            except Exception as problem:          # a fault in our own code: never hide it
                asyncio.get_running_loop().call_exception_handler({"message": f"{host}:{port} handler failed", "exception": problem})
            finally:
                self.tasks.discard(task)
                writer.close()

        def factory() -> asyncio.StreamReaderProtocol:
            loop = asyncio.get_running_loop()
            return asyncio.StreamReaderProtocol(asyncio.StreamReader(limit=limit, loop=loop), guarded, loop=loop)

        return await self.listen(host, port, factory)

    # -- connecting ----------------------------------------------------------
    def target(self, src_ip: str, dst: str, port: int) -> str:
        """Check a destination before dialling. Only inventory ports can be reached,
        so nothing in the company ever touches this PC's own services."""
        ip = self.resolve(dst)
        if ip is None:
            raise NetError(f"Could not resolve host: {dst}")
        host = self.name_of[ip]
        if not self.permitted(src_ip, host, port)[0]:
            self.decide(src_ip, host, port)
            raise NetError(f"connect to {dst} port {port}: Connection timed out")
        if host in self.down:
            raise NetError(f"connect to {dst} port {port}: No route to host")
        if port not in self.ports_of[host]:
            raise NetError(f"connect to {dst} port {port}: Connection refused")
        return ip

    async def connect(self, src_ip: str, dst: str, port: int, limit: int = 2 ** 20,
                      ssl=None) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        """Open a real connection whose source address is the calling host."""
        ip = self.target(src_ip, dst, port)
        require_loopback(src_ip)
        try:
            return await asyncio.wait_for(
                asyncio.open_connection(ip, port, local_addr=(src_ip, 0), limit=limit, ssl=ssl), 8)
        except (OSError, asyncio.TimeoutError):
            raise NetError(f"connect to {dst} port {port}: Connection refused") from None


def reuse_free_udp(ip: str, port: int) -> socket.socket:
    require_loopback(ip)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((ip, port))
    return sock
