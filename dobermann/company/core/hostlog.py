"""Native host logs, written to each host's own virtual disk.

Linux hosts write syslog-style text under /var/log. Windows hosts write their
Security log as JSON lines with the usual event IDs. Nothing is collected or
normalised here; that is the next layer's job. Because the files are ordinary
files on the host, an intruder with enough rights can edit or delete them.
"""
from __future__ import annotations

import json
import random
import threading
import time

from .vfs import Vfs, VfsError

ROTATE_AT = 5 * 1024 * 1024
WINDOWS_LOG = "/C/Windows/System32/winevt/Logs/Security.jsonl"

WINDOWS_EVENTS = {
    1102: "The audit log was cleared",
    4624: "An account was successfully logged on",
    4625: "An account failed to log on",
    4634: "An account was logged off",
    4663: "An attempt was made to access an object",
    4688: "A new process has been created",
    4689: "A process has exited",
    4698: "A scheduled task was created",
    4740: "A user account was locked out",
}


class HostLog:
    def __init__(self, hostname: str, vfs: Vfs, retention_days: int = 90) -> None:
        """Configure native logging for a host and its virtual filesystem."""
        self.hostname = hostname
        self.vfs = vfs
        self.retention_days = retention_days
        self.lock = threading.Lock()
        self.pids: dict[str, int] = {}
        self.folder = "/C/inetpub/logs" if vfs.windows else "/var/log"

    def _append(self, path: str, line: str) -> None:
        """Rotate a full log when needed, then append one complete line."""
        with self.lock:
            try:
                real = self.vfs.real(path)
                if real.exists() and real.stat().st_size > ROTATE_AT:
                    self._rotate(path)
                self.vfs.write(path, line + "\n", append=True, save=False)
            except VfsError:
                pass                     # a broken log must never break the service

    def _rotate(self, path: str) -> None:
        """Remove expired archives and rename the active log with its rotation time."""
        real = self.vfs.real(path)
        for old in real.parent.glob(real.name + ".*"):
            if time.time() - old.stat().st_mtime > self.retention_days * 86400:
                old.unlink()
        real.replace(real.with_name(f"{real.name}.{int(time.time())}"))

    def pid(self, program: str) -> int:
        """Return the process ID used for a program's log messages."""
        return self.pids.setdefault(program, random.randint(400, 4000))

    def syslog(self, file: str, program: str, message: str, pid: int | None = None) -> None:
        """e.g. 'Dec 25 10:00:00 web01 sshd[812]: Failed password for ...'"""
        stamp = time.strftime("%b %d %H:%M:%S")
        message = message.replace("\r", "\\r").replace("\n", "\\n")
        self._append(f"{self.folder}/{file}", f"{stamp} {self.hostname} {program}[{pid or self.pid(program)}]: {message}")

    def raw(self, file: str, line: str) -> None:
        """Write a service-formatted log record with embedded newlines escaped."""
        self._append(f"{self.folder}/{file}", line.replace("\r", "\\r").replace("\n", "\\n"))

    def access(self, src: str, user: str, method: str, path: str, status: int, size: int,
               referer: str, agent: str, site: str = "") -> None:
        """Combined log format, as written by nginx."""
        stamp = time.strftime("%d/%b/%Y:%H:%M:%S %z")
        clean = [str(v or "-").replace('"', "\\x22") for v in (user, path, referer, agent)]
        self.raw("nginx/access.log",
                 f'{src} - {clean[0]} [{stamp}] "{method} {clean[1]} HTTP/1.1" {status} {size} "{clean[2]}" "{clean[3]}"')

    def windows(self, event_id: int, **data) -> None:
        """Write a Windows Security event as a single JSON record."""
        record = {
            "TimeCreated": time.strftime("%Y-%m-%dT%H:%M:%S") + f".{int(time.time() * 1000) % 1000:03d}",
            "Computer": self.hostname, "Channel": "Security", "EventID": event_id,
            "Message": WINDOWS_EVENTS.get(event_id, ""), "EventData": data,
        }
        self._append(WINDOWS_LOG, json.dumps(record))
