"""Reaching a running company from another process: used by the command line."""
from __future__ import annotations

import asyncio
import json
import random
from pathlib import Path

from ..services.socks import answer, read_request, relay
from . import clients
from .fabric import NetError
from .settings import OPERATOR_IP, require_loopback


class Outside:
    """Same `connect` as the Fabric, using the address book of the running company."""

    def __init__(self, state: Path) -> None:
        file = state / "hosts.json"
        if not file.exists():
            raise SystemExit("The company has not been started yet. Run: python -m dobermann.company up")
        self.book = json.loads(file.read_text("utf-8"))
        self.hosts: dict[str, dict] = self.book["hosts"]
        self.by_ip = {h["ip"]: name for name, h in self.hosts.items()}

    def resolve(self, target: str) -> str | None:
        name = target.lower().rstrip(".").removesuffix("." + self.book["domain"])
        name = {"www": "web01", "api": "api01", "vpn": "vpn01", "mail": "mail01", "intranet": "intra01", "erp": "erp01"}.get(name, name)
        return self.hosts[name]["ip"] if name in self.hosts else name if name in self.by_ip else None

    def source(self, place: str) -> str:
        """'internet', 'operator', a host name, or an address in either range."""
        if place == "internet":
            return f"{self.book['internet']}.{random.randint(1, 250)}.{random.randint(1, 250)}"
        if place == "operator":
            return OPERATOR_IP
        ip = self.resolve(place) or place
        if not ip.startswith((self.book["prefix"] + ".", self.book["internet"] + ".")):
            raise SystemExit(f"Unknown place: {place}. Use a host name, 'internet' or 'operator'.")
        return require_loopback(ip)

    async def connect(self, src: str, dst: str, port: int, limit: int = 2 ** 20, ssl=None):
        ip = self.resolve(dst)
        if ip is None:
            raise NetError(f"{dst} is not a company host")
        if port not in self.hosts[self.by_ip[ip]]["ports"]:
            raise NetError(f"{dst} port {port}: connection refused")
        try:
            return await asyncio.wait_for(asyncio.open_connection(ip, port, local_addr=(src, 0), limit=limit, ssl=ssl), 10)
        except (OSError, asyncio.TimeoutError):
            raise NetError(f"{dst} port {port}: connection refused (is the company running, and does the firewall allow it?)") from None


async def socks_server(port: int, dial, report) -> asyncio.AbstractServer:
    """A local SOCKS5 proxy without a password. `dial(host, port)` makes the connection."""
    async def serve(reader, writer) -> None:
        try:
            _, count = await reader.readexactly(2)
            await reader.readexactly(count)
            writer.write(b"\x05\x00")
            command, host, target = await read_request(reader)
            if command != 1:
                writer.write(answer(7))
                return
            try:
                remote = await dial(host, target)
            except (NetError, OSError, asyncio.IncompleteReadError) as problem:
                report(f"refused  {host}:{target}  {problem}")
                writer.write(answer(5))
                return
            report(f"open     {host}:{target}")
            writer.write(answer(0))
            await relay((reader, writer), remote)
        except (OSError, asyncio.IncompleteReadError, ValueError):
            pass
        finally:
            writer.close()
    return await asyncio.start_server(serve, OPERATOR_IP, port)


async def vpn_login(net: Outside, src: str, user: str, password: str, code: str = "") -> dict:
    """Log in on the VPN page and return the tunnel details."""
    from urllib.parse import urlencode

    body = urlencode({"username": user, "password": password, "code": code}).encode()
    form = {"Content-Type": "application/x-www-form-urlencoded"}
    reply = await clients.http(net, src, "POST", "https://vpn01/login", form, body)
    if reply.status != 302:
        text = reply.text.split('role="alert">')[-1].split("<")[0] if 'role="alert"' in reply.text else reply.reason
        raise NetError(text)
    cookie = "session=" + reply.cookies()["session"]
    details = await clients.http(net, src, "GET", "https://vpn01/", {"Cookie": cookie, "Accept": "application/json"})
    return json.loads(details.text)


async def vpn_dial(net: Outside, src: str, tunnel: dict, host: str, port: int):
    """Open one connection through the VPN tunnel."""
    reader, writer = await net.connect(src, "vpn01", 1080)
    try:
        user, key, name = tunnel["user"].encode(), tunnel["key"].encode(), host.encode()
        writer.write(b"\x05\x01\x02")
        if await reader.readexactly(2) != b"\x05\x02":
            raise NetError("the VPN refused the tunnel")
        writer.write(bytes([1, len(user)]) + user + bytes([len(key)]) + key)
        if (await reader.readexactly(2))[1] != 0:
            raise NetError("the VPN session has ended")
        writer.write(b"\x05\x01\x00\x03" + bytes([len(name)]) + name + port.to_bytes(2, "big"))
        if (await reader.readexactly(10))[1] != 0:
            raise NetError(f"{host} port {port} cannot be reached through the VPN")
    except (Exception, asyncio.CancelledError):
        writer.close()
        raise
    return reader, writer
