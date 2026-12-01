"""Follows every log file on every host and stores each line once.

The collector reads the hosts' virtual disks directly, as an agent on each machine
would. It keeps its own copy and its own reading positions outside the company, so
wiping a log on a host removes nothing here; it only adds an event saying so.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import sys
import time
from collections import Counter
from pathlib import Path

import yaml

from ..company.core.settings import PACKAGE
from ..company.core.vfs import _SCRAMBLE, _skip
from ..company.runtime import MARKER
from .normalize import UTC, Inventory, iso, normalize
from .parsers import IIS_PATH, LINUX_PATH, ROTATED, WINDOWS_PATH, known
from .store import Store

CHUNK = 4 * 1024 * 1024                  # read at most this much of one file per round
TAIL = 256                               # bytes before the reading position, kept to notice rewriting
FOLDERS = (LINUX_PATH, IIS_PATH, WINDOWS_PATH)

if sys.platform == "win32":
    import ctypes
    import msvcrt
    from ctypes import wintypes

    _create_file = ctypes.WinDLL("kernel32", use_last_error=True).CreateFileW
    _create_file.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
    _create_file.restype = wintypes.HANDLE

    def _shared(path: str, flags: int) -> int:
        """Open without getting in the way: Python's own open() on Windows would make
        the company's log rotation, or an intruder's `rm`, fail while we read."""
        read, share_all, existing, normal = 0x80000000, 1 | 2 | 4, 3, 0x80
        handle = _create_file(path, read, share_all, None, existing, normal, None)
        if handle in (None, wintypes.HANDLE(-1).value):
            raise ctypes.WinError(ctypes.get_last_error())
        return msvcrt.open_osfhandle(handle, os.O_RDONLY)
else:
    _shared = None


def identity(info: os.stat_result) -> str:
    """Stays the same when a file is renamed, so rotation does not lose our place."""
    return f"{info.st_dev:x}-{info.st_ino:x}"


class CompanyChanged(Exception):
    """The company was reset in the middle of a round; what we saw is not trustworthy."""


class AlreadyRunning(RuntimeError):
    pass


class Lock:
    """Two collectors on one store would file everything twice."""

    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self.handle = open(path, "a+b")
        try:
            if sys.platform == "win32":
                self.handle.seek(0)
                msvcrt.locking(self.handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(self.handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            self.handle.close()
            raise AlreadyRunning("another collector is already using this store") from None

    def release(self) -> None:
        self.handle.close()


class Collector:
    def __init__(self, state: Path, store: Store, retention_days: float | None = None) -> None:
        self.state, self.store = Path(state), store
        logging = yaml.safe_load((PACKAGE / "policies.yaml").read_text("utf-8"))["logging"]
        self.host_retention = logging["retention_days"] * 86400            # hosts drop their own old logs after this
        self.retention_days = logging["retention_days"] if retention_days is None else retention_days
        self.inventory: Inventory | None = None
        self._book_time = 0
        self._seen: dict[tuple[str, str], tuple[int, int]] = {}            # size and time when last read
        self._missing: Counter = Counter()

    # -- the company -----------------------------------------------------------
    def _created(self) -> str | None:
        """Identifies this build of the company. None while there is nothing to read."""
        try:
            return str(json.loads((self.state / MARKER).read_text("utf-8"))["created"])
        except (OSError, ValueError, KeyError, TypeError):
            return None

    def _refresh_inventory(self) -> bool:
        file = self.state / "hosts.json"
        try:
            changed = file.stat().st_mtime_ns
            if changed != self._book_time:
                self.inventory = Inventory.load(self.state)
                self._book_time = changed
        except (OSError, ValueError, KeyError):                 # being written, or not started yet
            pass
        return self.inventory is not None

    # -- one round ---------------------------------------------------------------
    def poll(self) -> int:
        """Read everything new. Returns the number of events stored."""
        created = self._created()
        if created is None or not self._refresh_inventory():
            return 0
        seen, missing = dict(self._seen), Counter(self._missing)
        try:
            with self.store.transaction():
                events = self._rebuilt(created) + self._round()
                if self._created() != created:
                    raise CompanyChanged
                self.store.add(events)
                if events:
                    self.store.set_meta("last_collected", iso(dt.datetime.now(UTC)))
            return len(events)
        except CompanyChanged:
            self._seen, self._missing = seen, missing
            return 0
        except BaseException:
            self._seen, self._missing = seen, missing           # nothing was saved, so read it again
            raise

    def catch_up(self) -> int:
        total = 0
        while count := self.poll():
            total += count
        return total

    def _rebuilt(self, created: str) -> list[dict]:
        before = self.store.meta("company_created")
        if before == created:
            return []
        self.store.set_meta("company_created", created)
        self.store.db.execute("DELETE FROM files")
        self._seen.clear()
        self._missing.clear()
        return [self.note("collector.company_reset", reason="the company was rebuilt; its logs start again")] if before else []

    def _round(self) -> list[dict]:
        events: list[dict] = []
        places = {(r["host"], r["file_id"]): r for r in self.store.db.execute("SELECT * FROM files")}
        present = set()
        for host, path, real in self._files():
            try:
                info = os.stat(real)
                key = (host, identity(info))
                present.add(key)
                stamp = (info.st_size, info.st_mtime_ns)
                place = places.get(key)
                if self._seen.get(key) == stamp and place is not None and place["path"] == path:
                    continue
                found, finished = self._read(host, path, real, key[1], place, events)
            except OSError:
                continue                                        # gone or locked just now; next round decides
            events += found
            if finished:
                self._seen[key] = stamp
        for key, place in places.items():
            if key in present:
                self._missing.pop(key, None)
                continue
            self._missing[key] += 1
            if self._missing[key] < 2:                          # it may be between two names, mid-rotation
                continue
            del self._missing[key]
            self._seen.pop(key, None)
            self.store.db.execute("DELETE FROM files WHERE host = ? AND file_id = ?", key)
            rotated = ROTATED.search(place["path"])
            if not (rotated and time.time() - int(rotated[1]) > self.host_retention):
                events.append(self.note("log.deleted", key[0], place["path"], f"{place['path']} was deleted"))
        return events

    def _files(self):
        """(host, path on that host, real path) of every log file."""
        root = self.state / "hosts"
        for host in sorted(self.inventory.ip_of):
            for folder in FOLDERS:
                base = root / host / folder.strip("/")
                for where, _, names in os.walk(base):
                    for name in names:
                        real = Path(where) / name
                        if not _skip(real):
                            yield host, folder + real.relative_to(base).as_posix(), real

    # -- one file ------------------------------------------------------------------
    def _read(self, host: str, path: str, real: Path, file_id: str, place, so_far: list[dict]) -> tuple[list[dict], bool]:
        """New lines of one file. The second value is False if there is more to read.
        `so_far` holds this round's events, which are not in the store yet."""
        events: list[dict] = []
        offset, tail = (place["offset"], place["tail"]) if place else (0, b"")
        # A new file under an odd or an already rotated name may be a copy of a log we have.
        repeats = place is None and (not known(path) or bool(ROTATED.search(path)))
        with open(real, "rb", buffering=0, opener=_shared) as file:
            info = os.fstat(file.fileno())
            if file_id != identity(info):                       # rotated between looking and opening
                raise FileNotFoundError(path)
            size, limit = info.st_size, CHUNK
            file.seek(max(offset - len(tail), 0))
            if size < offset or file.read(len(tail)) != tail:
                kind = "truncated" if size < offset else "modified"
                events.append(self.note(f"log.{kind}", host, path, f"{path} was {kind} on the host", {"size_before": offset, "size_now": size}))
                offset, limit, repeats = 0, size, True          # start over, skipping what is already stored
            file.seek(offset)
            data = bytearray()
            while len(data) < limit and (piece := file.read(limit - len(data))):
                data += piece
        text = bytes(data).translate(_SCRAMBLE)
        end = text.rfind(b"\n") + 1
        if ROTATED.search(path) and offset + len(text) >= size or (end == 0 and len(text) >= CHUNK):
            end = len(text)                                     # nobody will finish this line
        lines = [l.decode("utf-8", "replace") for l in text[:end].removesuffix(b"\n").split(b"\n")] if end else []
        lines = [l for l in lines if l.strip()]
        rewritten = bool(events)
        if repeats and lines:
            lines = self._unstored(host, lines, so_far)
        now = dt.datetime.now(UTC)
        for line in lines:
            event = normalize(host, path, line, self.inventory, now)
            event["file_id"] = file_id
            if rewritten:
                event["details"]["after_tampering"] = True      # this copy of the log is not the original
            events.append(event)
        used = bytes(data[:end])
        tail = ((tail if offset else b"") + used)[-TAIL:]
        if place is None or used or rewritten or place["path"] != path:
            self.store.db.execute("INSERT OR REPLACE INTO files VALUES(?, ?, ?, ?, ?)", (host, file_id, path, offset + end, tail))
        return events, offset + len(text) >= size

    def _unstored(self, host: str, lines: list[str], so_far: list[dict]) -> list[str]:
        """Leave out lines this host already gave us, counting how often each occurs."""
        wanted = set(lines)
        have = Counter(r["raw"] for r in self.store.db.execute("SELECT raw FROM events WHERE host = ?", (host,)) if r["raw"] in wanted)
        have.update(e["raw"] for e in so_far if e["host"] == host)
        fresh = []
        for line in lines:
            if have[line] > 0:
                have[line] -= 1
            else:
                fresh.append(line)
        return fresh

    # -- the collector's own events ----------------------------------------------------
    def note(self, kind: str, host: str = "siem", path: str | None = None, reason: str | None = None, details: dict | None = None) -> dict:
        now = iso(dt.datetime.now(UTC))
        return {"timestamp": now, "collected_at": now, "host": host, "source": "collector", "event_type": kind, "reason": reason,
                "log_path": path, "details": details or {}, "raw": f"collector: {reason or kind}"}

    def started(self) -> None:
        with self.store.transaction():
            clean = self.store.meta("running") != "yes"
            self.store.add([self.note("collector.started", reason=None if clean else "the last run ended without stopping properly",
                                      details={"last_collected": self.store.meta("last_collected")})])
            self.store.set_meta("running", "yes")

    def stopped(self) -> None:
        with self.store.transaction():
            self.store.add([self.note("collector.stopped")])
            self.store.set_meta("running", "no")

    def purge(self) -> int:
        with self.store.transaction():
            return self.store.purge(iso(dt.datetime.now(UTC) - dt.timedelta(days=self.retention_days)))
