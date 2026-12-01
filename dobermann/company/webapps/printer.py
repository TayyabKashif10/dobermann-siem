"""Status page of the office printer."""
from __future__ import annotations

import time

from .base import WebService


class PrinterWebService(WebService):
    name, title, template = "printerweb", "Printer", "printer.html"
    program = "goahead"

    def routes(self, router) -> None:
        router.add_get("/", self.home)

    async def home(self, request):
        jobs = [{"id": e.name.removesuffix(".prn"), "size": e.size, "time": e.mtime} for e in self.host.vfs.list("/spool")][-30:][::-1]
        return self.page(request, jobs=jobs, up=int((time.time() - self.host.booted) / 60))
