"""Per-host virtual disk: a real folder that nothing inside the company can escape."""
from __future__ import annotations

import json
import posixpath
import re
import shutil
import time
from dataclasses import dataclass
from pathlib import Path

MAX_FILE = 16 * 1024 * 1024
# Virtual-disk file contents are stored lightly scrambled so the host's own
# antivirus never sees a signature in them. This matters because an attacker in
# the lab can upload or write a web shell, and a scanner would otherwise lock the
# file (and alarm the user's real machine). It is obfuscation for host safety, not
# security: the company's own tools read the bytes back in the clear. SQLite
# databases are opened directly by path and are never scrambled.
_SCRAMBLE = bytes(b ^ 0x5A for b in range(256))

def _skip(path) -> bool:
    name = path.name
    return name.endswith((".db", ".db-wal", ".db-shm", ".db-journal"))
_RESERVED = re.compile(r"^(con|prn|aux|nul|com\d|lpt\d)(\..*)?$", re.I)
_BAD_CHARS = re.compile(r'[<>:"|?*\x00-\x1f\\]')


class VfsError(OSError):
    """A filesystem error worded the way the simulated OS would word it."""


@dataclass
class Entry:
    name: str
    is_dir: bool
    size: int
    mtime: float
    owner: str
    mode: int


class Vfs:
    def __init__(self, root: Path, meta_file: Path, windows: bool = False) -> None:
        self.root = root.resolve()
        self.meta_file = meta_file
        self.windows = windows
        self.root.mkdir(parents=True, exist_ok=True)
        self.meta: dict[str, list] = {}
        if meta_file.exists():
            self.meta = json.loads(meta_file.read_text("utf-8"))

    # -- paths ---------------------------------------------------------------
    def norm(self, path: str, cwd: str = "/") -> str:
        """Virtual absolute path, always starting with '/' and free of '..'."""
        path = path or "."
        if self.windows:
            path = path.replace("\\", "/")
            drive = re.match(r"^/?([A-Za-z]):/?", path)
            if drive:
                path = f"/{drive[1].upper()}/{path[drive.end():]}"
            elif path.startswith("/") and not re.match(r"^/[A-Z](/|$)", path):
                path = "/C" + path
        return posixpath.normpath("/" + posixpath.join(cwd, path).lstrip("/"))

    def real(self, path: str) -> Path:
        """Map a virtual path to disk, refusing anything outside this host."""
        path = self.norm(path)
        parts = [p for p in path.split("/") if p]
        for part in parts:
            if _BAD_CHARS.search(part) or _RESERVED.match(part) or part != part.rstrip(". ") or len(part) > 150:
                raise VfsError(f"{path}: Invalid argument")
        target = self.root.joinpath(*parts)
        if not target.resolve().is_relative_to(self.root):
            raise VfsError(f"{path}: Permission denied")
        return target

    def display(self, path: str) -> str:
        """Virtual path as the host's own users would write it."""
        if not self.windows:
            return path
        parts = [p for p in path.split("/") if p]
        if not parts:
            return "C:\\"
        return parts[0] + ":\\" + "\\".join(parts[1:])

    # -- metadata ------------------------------------------------------------
    def stat(self, path: str) -> Entry:
        path = self.norm(path)
        real = self.real(path)
        try:
            info = real.stat()
        except OSError:
            raise VfsError(f"{path}: No such file or directory") from None
        is_dir = real.is_dir()
        owner, mode = self.meta.get(path, ("root", 0o755 if is_dir else 0o644))
        return Entry(real.name, is_dir, 0 if is_dir else info.st_size, info.st_mtime, owner, mode)

    def set_meta(self, path: str, owner: str | None = None, mode: int | None = None, save: bool = True) -> None:
        path = self.norm(path)
        current = self.stat(path)
        self.meta[path] = [owner or current.owner, current.mode if mode is None else mode]
        if save:
            self.save_meta()

    def save_meta(self) -> None:
        self.meta_file.parent.mkdir(parents=True, exist_ok=True)
        self.meta_file.write_text(json.dumps(self.meta), "utf-8")

    def can(self, user: str, path: str, want: str) -> bool:
        """Unix-style check: root, then owner bits, then everyone-else bits."""
        if user == "root":
            return True
        path = self.norm(path)
        bit = {"r": 4, "w": 2, "x": 1}[want]
        parent = posixpath.dirname(path)
        while parent != "/":            # every folder on the way must be searchable
            if self.exists(parent) and not self._bits(user, parent) & 1:
                return False
            parent = posixpath.dirname(parent)
        if not self.exists(path):
            return want == "w" and bool(self._bits(user, posixpath.dirname(path)) & 2)
        return bool(self._bits(user, path) & bit)

    def _bits(self, user: str, path: str) -> int:
        if not self.exists(path):
            return 0
        entry = self.stat(path)
        return (entry.mode >> 6) & 7 if entry.owner == user else entry.mode & 7

    # -- operations ----------------------------------------------------------
    def exists(self, path: str) -> bool:
        try:
            return self.real(path).exists()
        except VfsError:
            return False

    def is_dir(self, path: str) -> bool:
        return self.exists(path) and self.real(path).is_dir()

    def list(self, path: str) -> list[Entry]:
        path = self.norm(path)
        real = self.real(path)
        if not real.exists():
            raise VfsError(f"{path}: No such file or directory")
        if not real.is_dir():
            return [self.stat(path)]
        return [self.stat(posixpath.join(path, child.name)) for child in sorted(real.iterdir(), key=lambda p: p.name.lower())]

    def read(self, path: str) -> bytes:
        real = self.real(path)
        if real.is_dir():
            raise VfsError(f"{self.norm(path)}: Is a directory")
        try:
            data = real.read_bytes()
        except OSError:
            raise VfsError(f"{self.norm(path)}: No such file or directory") from None
        return data if _skip(real) else data.translate(_SCRAMBLE)

    def read_text(self, path: str) -> str:
        return self.read(path).decode("utf-8", "replace")

    def write(self, path: str, data: bytes | str, owner: str | None = None, mode: int | None = None,
              append: bool = False, save: bool = True) -> None:
        if isinstance(data, str):
            data = data.encode("utf-8")
        path = self.norm(path)
        real = self.real(path)
        if real.is_dir():
            raise VfsError(f"{path}: Is a directory")
        size = real.stat().st_size if append and real.exists() else 0
        if size + len(data) > MAX_FILE:
            raise VfsError(f"{path}: No space left on device")
        is_new = not real.exists()
        real.parent.mkdir(parents=True, exist_ok=True)
        stored = data if _skip(real) else data.translate(_SCRAMBLE)
        try:
            with open(real, "ab" if append else "wb") as handle:
                handle.write(stored)
        except OSError:
            raise VfsError(f"{path}: Permission denied") from None
        if (is_new and owner) or mode is not None:
            self.set_meta(path, owner, mode, save)

    def mkdir(self, path: str, owner: str | None = None, mode: int | None = None, save: bool = True) -> None:
        self.real(path).mkdir(parents=True, exist_ok=True)
        if owner or mode is not None:
            self.set_meta(path, owner, mode, save)

    def remove(self, path: str, recursive: bool = False) -> None:
        path = self.norm(path)
        real = self.real(path)
        if path == "/" or real == self.root:
            raise VfsError("/: Operation not permitted")
        if not real.exists():
            raise VfsError(f"{path}: No such file or directory")
        if real.is_dir():
            if not recursive:
                raise VfsError(f"{path}: Is a directory")
            shutil.rmtree(real)
        else:
            real.unlink()
        gone = [p for p in self.meta if p == path or p.startswith(path + "/")]
        for p in gone:
            del self.meta[p]
        if gone:
            self.save_meta()

    def walk(self, path: str = "/"):
        path = self.norm(path)
        for entry in self.list(path):
            child = posixpath.join(path, entry.name)
            yield child, entry
            if entry.is_dir:
                yield from self.walk(child)

    def set_mtime(self, path: str, when: float) -> None:
        import os
        os.utime(self.real(path), (when, when))


def human_time(ts: float) -> str:
    return time.strftime("%b %d %H:%M", time.localtime(ts))
