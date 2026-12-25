"""Office printer: raw jobs on port 9100, kept in its spool folder."""
from __future__ import annotations

import asyncio
import time

from ..core.host import Service


class PrinterService(Service):
    name, program = "printer", "rawprintd"

    async def open(self) -> None:
        self.servers = [await self.company.fabric.listen_stream(self.host.name, self.port, self.serve)]

    async def serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        src, data = writer.get_extra_info("peername")[0], b""
        while len(data) < 2 ** 20:
            chunk = await asyncio.wait_for(reader.read(65536), 30)
            if not chunk:
                break
            data += chunk
            if data.startswith(b"@PJL INFO ID"):
                writer.write(b'@PJL INFO ID\r\n"Brackenfield OfficeJet 4200"\r\n\x0c')
                await writer.drain()
                data = b""
        if data:
            number = int(time.time() * 1000)
            self.host.vfs.write(f"/spool/{number}.prn", data, save=False)
            self.host.log.syslog("print.log", "rawprintd", f"job={number} src={src} bytes={len(data)}")
