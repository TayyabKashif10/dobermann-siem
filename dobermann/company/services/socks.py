"""The VPN tunnel: SOCKS5 with the key issued by the VPN login page. Traffic leaves
from the session's own VPN-pool address, so internal hosts see a VPN client."""
from __future__ import annotations

import asyncio
import ipaddress
import struct

from ..core.fabric import NetError
from ..core.host import Service


async def relay(a: tuple[asyncio.StreamReader, asyncio.StreamWriter], b: tuple[asyncio.StreamReader, asyncio.StreamWriter]) -> tuple[int, int]:
    """Copy both ways until both sides have finished. Returns bytes each way."""
    async def copy(reader, writer) -> int:
        total = 0
        try:
            while data := await reader.read(65536):
                writer.write(data)
                await writer.drain()
                total += len(data)
            if writer.can_write_eof():
                writer.write_eof()
        except (OSError, RuntimeError):
            writer.close()
        return total
    try:
        return tuple(await asyncio.gather(copy(a[0], b[1]), copy(b[0], a[1])))
    finally:
        a[1].close()
        b[1].close()


async def read_request(reader: asyncio.StreamReader) -> tuple[int, str, int]:
    _, command, _, kind = await reader.readexactly(4)
    if kind == 1:
        host = str(ipaddress.ip_address(await reader.readexactly(4)))
    elif kind == 3:
        host = (await reader.readexactly((await reader.readexactly(1))[0])).decode("ascii", "replace")
    else:
        host = str(ipaddress.ip_address(await reader.readexactly(16)))
    return command, host, struct.unpack(">H", await reader.readexactly(2))[0]


def answer(code: int) -> bytes:
    return bytes([5, code, 0, 1, 0, 0, 0, 0, 0, 0])


class SocksService(Service):
    name, program = "socks", "/usr/sbin/vpnd --pool"

    async def open(self) -> None:
        self.servers = [await self.company.fabric.listen_stream(self.host.name, self.port, self.serve)]

    async def serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        src, log = writer.get_extra_info("peername")[0], self.host.log
        version, count = await reader.readexactly(2)
        methods = await reader.readexactly(count)
        if version != 5 or 2 not in methods:
            writer.write(b"\x05\xff")
            await writer.drain()
            return
        writer.write(b"\x05\x02")
        await reader.readexactly(1)
        name = (await reader.readexactly((await reader.readexactly(1))[0])).decode("utf-8", "replace")
        key = (await reader.readexactly((await reader.readexactly(1))[0])).decode("utf-8", "replace")
        session = self.company.sessions.get(key, "vpn")
        if session is None or session.user != name.lower():
            log.syslog("vpn.log", "vpnd", f"tunnel refused user={name!r} src={src}")
            writer.write(b"\x01\x01")
            await writer.drain()
            return
        writer.write(b"\x01\x00")
        command, host, port = await read_request(reader)
        if command != 1:
            writer.write(answer(7))
            await writer.drain()
            return
        pool_ip = session.data["pool_ip"]
        try:
            remote = await self.company.fabric.connect(pool_ip, host, port)
        except NetError as problem:
            log.syslog("vpn.log", "vpnd", f"connect failed user={session.user} pool_ip={pool_ip} dst={host}:{port} reason=\"{problem}\"")
            writer.write(answer(5 if "refused" in str(problem) else 4))
            await writer.drain()
            return
        writer.write(answer(0))
        links = session.data.setdefault("links", set())
        links.add(writer)
        log.syslog("vpn.log", "vpnd", f"connect user={session.user} src={src} pool_ip={pool_ip} dst={host}:{port}")
        try:
            sent, received = await relay((reader, writer), remote)
            log.syslog("vpn.log", "vpnd", f"closed user={session.user} dst={host}:{port} sent={sent} received={received}")
        finally:
            links.discard(writer)
