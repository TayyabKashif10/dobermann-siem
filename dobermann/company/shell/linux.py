"""The Linux shell found on company servers."""
from __future__ import annotations

import base64
import fnmatch
import hashlib
import io
import posixpath
import random
import re
import tarfile
import time

from ..core import clients
from ..core.directory import DirectoryError, password_matches
from ..core.fabric import NetError
from ..core.vfs import VfsError, human_time
from .base import Out, Shell, ShellExit, nap, table

BUILTIN_PATHS = {"cat": "/bin/cat", "ls": "/bin/ls", "tar": "/bin/tar", "bash": "/bin/bash", "sh": "/bin/sh"}


def split_flags(args: list[str], valued: str = "") -> tuple[set[str], dict[str, str], list[str]]:
    """'-la -n 5 file' -> ({'l','a'}, {'n': '5'}, ['file'])"""
    flags, values, rest, i = set(), {}, [], 0
    while i < len(args):
        arg = args[i]
        if arg == "--":
            rest += args[i + 1:]
            break
        if arg.startswith("--"):
            flags.add(arg[2:])
        elif arg.startswith("-") and len(arg) > 1:
            for at, letter in enumerate(arg[1:], 1):
                if letter in valued:
                    attached = arg[at + 1:]
                    if not attached:
                        i += 1
                        attached = args[i]
                    values[letter] = attached
                    break
                flags.add(letter)
        else:
            rest.append(arg)
        i += 1
    return flags, values, rest


class LinuxShell(Shell):
    prefix = "bash"

    def __init__(self, company, host, user, src="-", io=None, cwd=None, env=None) -> None:
        super().__init__(company, host, user, src, io)
        home = self.home()
        if user not in ("root", "www-data") and not self.vfs.exists(home):
            self.vfs.mkdir(home, user, 0o700)
        self.cwd = cwd or (home if self.vfs.is_dir(home) else "/")
        self.env = env or {"USER": user, "HOME": home, "SHELL": "/bin/bash", "PATH": "/usr/local/bin:/usr/bin:/bin",
                           "HOSTNAME": host.name, "LANG": "en_GB.UTF-8"}

    # -- identity ----------------------------------------------------------------
    @property
    def account(self):
        return self.company.directory.users.get(self.user)

    def groups(self) -> list[str]:
        return ["root"] if self.user == "root" else sorted(self.account.roles) if self.account else [self.user]

    def uid(self, user: str) -> int:
        account = self.company.directory.users.get(user)
        return account.uid if account else {"root": 0, "www-data": 33, "postgres": 110}.get(user, 65534)

    def home(self) -> str:
        return {"root": "/root", "www-data": "/var/www"}.get(self.user, f"/home/{self.user}")

    def prompt(self) -> str:
        shown = self.cwd.replace(self.home(), "~", 1) if (self.cwd + "/").startswith(self.home() + "/") else self.cwd
        return f"{self.user}@{self.host.name}:{shown}{'#' if self.user == 'root' else '$'} "

    def readable(self, path: str) -> bool:
        if super().readable(path):
            return True
        # Roles with log access may read, never change, anything under /var/log.
        return (path + "/").startswith("/var/log/") and self.company.policy.authorize(self.account, "logs.read", self.host.name, quiet=True)

    def record(self, argv: list[str]) -> None:
        line = " ".join(argv)[:400].replace('"', "'")
        self.host.log.raw("audit/audit.log", f'type=EXECVE msg=audit({time.time():.3f}) user="{self.user}" src="{self.src}" cwd="{self.cwd}" cmd="{line}"')

    def on_history(self, line: str) -> None:
        if self.vfs.is_dir(self.home()):
            self.vfs.write(f"{self.home()}/.bash_history", line + "\n", owner=self.user, append=True)

    # -- files -------------------------------------------------------------------
    async def cmd_ls(self, args, stdin):
        flags, _, names = split_flags(args)
        out, err, many = [], [], len(names) > 1
        for name in names or ["."]:
            path = self.path(name)
            if not self.vfs.exists(path):
                err.append(f"ls: cannot access '{name}': No such file or directory\n")
                continue
            if self.vfs.is_dir(path) and not self.readable(path):
                err.append(f"ls: cannot open directory '{name}': Permission denied\n")
                continue
            entries = [self.vfs.stat(path)] if "d" in flags else self.vfs.list(path)
            if not self.vfs.is_dir(path) or "d" in flags:
                entries[0].name = name
            entries = [e for e in entries if flags & {"a", "A"} or not e.name.startswith(".") or e.name == name]
            if "t" in flags:
                entries.sort(key=lambda e: -e.mtime)
            if many and self.vfs.is_dir(path):
                out.append(f"{name}:\n")
            if "l" in flags:
                out.append(table([[self._mode(e), e.owner, e.size, human_time(e.mtime), e.name] for e in entries], 1))
            else:
                out.append("".join(e.name + "\n" for e in entries))
        return Out("".join(out), "".join(err), 2 if err else 0)

    @staticmethod
    def _mode(entry) -> str:
        bits = "".join(c if entry.mode >> (8 - i) & 1 else "-" for i, c in enumerate("rwxrwxrwx"))
        return ("d" if entry.is_dir else "-") + bits

    async def cmd_cat(self, args, stdin):
        names = [a for a in args if not a.startswith("-") or a == "-"]
        return self._each(names, stdin, lambda text: text)

    def _each(self, names, stdin, transform):
        out, err = [], []
        for name in names or ["-"]:
            try:
                out.append(transform(stdin if name == "-" else self.read(name)))
            except VfsError as problem:
                err.append(f"{problem}\n")
        return Out("".join(out), "".join(err), 1 if err else 0)

    async def cmd_cd(self, args, stdin):
        path = self.path(args[0] if args else self.home())
        if not self.vfs.is_dir(path):
            return Out(err=f"bash: cd: {args[0]}: No such file or directory\n", code=1)
        if not self.vfs.can(self.user, path, "x"):
            return Out(err=f"bash: cd: {args[0]}: Permission denied\n", code=1)
        self.cwd = path
        return Out()

    async def cmd_pwd(self, args, stdin):
        return Out(self.cwd + "\n")

    async def cmd_echo(self, args, stdin):
        flags = {a for a in args[:2] if re.fullmatch(r"-[neE]+", a)}
        text = " ".join(a for i, a in enumerate(args) if not (i < 2 and a in flags))
        if any("e" in f for f in flags):
            text = text.replace("\\n", "\n").replace("\\t", "\t")
        return Out(text + ("" if any("n" in f for f in flags) else "\n"))

    async def cmd_mkdir(self, args, stdin):
        _, _, names = split_flags(args, "m")
        for name in names:
            path = self.path(name)
            parent = posixpath.dirname(path)
            while not self.vfs.exists(parent):
                parent = posixpath.dirname(parent)
            if not self.vfs.can(self.user, parent, "w"):
                raise VfsError(f"cannot create directory '{name}': Permission denied")
            if not self.vfs.exists(path):
                self.vfs.mkdir(path, self.user)
        return Out()

    async def cmd_rm(self, args, stdin):
        flags, _, names = split_flags(args)
        err = []
        for name in names:
            path = self.path(name)
            if not self.vfs.exists(path):
                if "f" not in flags:
                    err.append(f"rm: cannot remove '{name}': No such file or directory\n")
            elif not self.vfs.can(self.user, posixpath.dirname(path), "w"):
                err.append(f"rm: cannot remove '{name}': Permission denied\n")
            else:
                self.vfs.remove(path, bool(flags & {"r", "R", "recursive"}))
        return Out(err="".join(err), code=1 if err else 0)

    async def cmd_touch(self, args, stdin):
        for name in split_flags(args)[2]:
            if self.vfs.exists(self.path(name)) and self.writable(self.path(name)):
                self.vfs.set_mtime(self.path(name), time.time())
            else:
                self.write(name, "")
        return Out()

    def _destination(self, source: str, target: str) -> str:
        path = self.path(target)
        return posixpath.join(path, posixpath.basename(self.path(source))) if self.vfs.is_dir(path) else path

    async def cmd_cp(self, args, stdin):
        flags, _, names = split_flags(args)
        for source in names[:-1]:
            path = self.path(source)
            if self.vfs.is_dir(path):
                if not flags & {"r", "R", "a"}:
                    return Out(err=f"cp: -r not specified; omitting directory '{source}'\n", code=1)
                base = self._destination(source, names[-1])
                for child, entry in list(self.vfs.walk(path)):
                    if not entry.is_dir and self.readable(child):
                        self._copy(child, base + child[len(path):])
            else:
                self.read(source)
                self._copy(path, self._destination(source, names[-1]))
        return Out()

    def _copy(self, source: str, target: str) -> None:
        probe = target
        while not self.vfs.exists(probe):
            probe = posixpath.dirname(probe)
        if not self.vfs.can(self.user, probe, "w"):
            raise VfsError(f"cannot create '{target}': Permission denied")
        self.vfs.write(target, self.vfs.read(source), owner=self.user)

    async def cmd_mv(self, args, stdin):
        _, _, names = split_flags(args)
        for source in names[:-1]:
            if not self.vfs.can(self.user, posixpath.dirname(self.path(source)), "w"):
                raise VfsError(f"cannot move '{source}': Permission denied")
        done = await self.cmd_cp(["-r", *names], stdin)
        return done if done.code else await self.cmd_rm(["-r", *names[:-1]], stdin)

    async def cmd_chmod(self, args, stdin):
        _, _, names = split_flags([a for a in args if not re.fullmatch(r"-R", a)])
        mode, *targets = names
        for name in targets:
            entry = self.vfs.stat(self.path(name))
            if self.user not in ("root", entry.owner):
                raise VfsError(f"changing permissions of '{name}': Operation not permitted")
            value = int(mode, 8) if mode.isdigit() else entry.mode | (0o111 if "x" in mode else 0o222 if "w" in mode else 0o444)
            self.vfs.set_meta(self.path(name), mode=value & 0o7777)
        return Out()

    async def cmd_chown(self, args, stdin):
        owner, *targets = split_flags(args)[2]
        if self.user != "root":
            raise VfsError(f"changing ownership of '{targets[0]}': Operation not permitted")
        for name in targets:
            self.vfs.set_meta(self.path(name), owner=owner.split(":")[0])
        return Out()

    async def cmd_find(self, args, stdin):
        start = args[0] if args and not args[0].startswith("-") else "."
        tests = args[1:] if args and not args[0].startswith("-") else args
        option = lambda name: tests[tests.index(name) + 1] if name in tests else None
        name, kind, owner, perm = option("-name") or option("-iname"), option("-type"), option("-user"), option("-perm")
        lines, base = [], self.path(start)

        def visit(path: str) -> None:
            for entry in self.vfs.list(path):
                child = posixpath.join(path, entry.name)
                shown = start.rstrip("/") + child[len(base.rstrip("/")):]
                if ((not name or fnmatch.fnmatch(entry.name, name)) and (not kind or (kind == "d") == entry.is_dir)
                        and (not owner or entry.owner == owner) and (not perm or entry.mode & int(perm.lstrip("-/"), 8))):
                    lines.append(shown + "\n")
                if entry.is_dir and self.readable(child):
                    visit(child)
        if not self.vfs.is_dir(base):
            raise VfsError(f"'{start}': No such file or directory")
        visit(base)
        return Out("".join(lines))

    async def cmd_tar(self, args, stdin):
        if not args:
            return Out(err="tar: You must specify one of the options\n", code=2)
        flags, i = args[0].lstrip("-"), 1
        archive = None
        if "f" in flags:
            archive, i = args[1], 2
        names = args[i:]
        if "c" in flags:
            buffer = io.BytesIO()
            with tarfile.open(fileobj=buffer, mode="w:gz" if "z" in flags else "w") as tar:
                for name in names:
                    path = self.path(name)
                    self.vfs.stat(path)
                    items = [path] if not self.vfs.is_dir(path) else [p for p, e in self.vfs.walk(path) if not e.is_dir]
                    for item in items:
                        if self.readable(item):
                            info = tarfile.TarInfo(item.lstrip("/"))
                            data = self.vfs.read(item)
                            info.size, info.mtime = len(data), int(self.vfs.stat(item).mtime)
                            tar.addfile(info, io.BytesIO(data))
            if archive in (None, "-"):
                return Out(base64.b64encode(buffer.getvalue()).decode() + "\n", "tar: binary output shown as base64\n")
            self.write(archive, "")
            self.vfs.write(self.path(archive), buffer.getvalue())
            return Out("".join(n + "\n" for n in names) if "v" in flags else "")
        self.read(archive)
        try:
            with tarfile.open(fileobj=io.BytesIO(self.vfs.read(self.path(archive)))) as tar:
                members = [m for m in tar.getmembers() if m.isfile()]
                if "t" in flags:
                    return Out("".join(m.name + "\n" for m in members))
                for member in members:                # written through the virtual disk, never extracted directly
                    self._copy_bytes(posixpath.join(self.cwd, member.name.lstrip("/")), tar.extractfile(member).read())
        except tarfile.TarError:
            return Out(err="tar: This does not look like a tar archive\n", code=2)
        return Out()

    def _copy_bytes(self, target: str, data: bytes) -> None:
        target, probe = self.path(target), self.path(target)
        while not self.vfs.exists(probe):
            probe = posixpath.dirname(probe)
        if not self.vfs.can(self.user, probe, "w"):
            raise VfsError(f"{target}: Permission denied")
        self.vfs.write(target, data, owner=self.user)

    # -- text ----------------------------------------------------------------------
    async def cmd_grep(self, args, stdin):
        flags, values, rest = split_flags(args, "eA")
        pattern = values.get("e") or rest.pop(0)
        try:
            regex = re.compile(re.escape(pattern) if "F" in flags else pattern[:200], re.I if "i" in flags else 0)
        except re.error:
            return Out(err="grep: Invalid regular expression\n", code=2)
        files: list[tuple[str, str]] = []
        for name in rest:
            path = self.path(name)
            if self.vfs.is_dir(path):
                if flags & {"r", "R"}:
                    files += [(name.rstrip("/") + p[len(path):], p) for p, e in self.vfs.walk(path) if not e.is_dir and self.readable(p)]
            else:
                self.read(name)
                files.append((name, path))
        sources = [(n, self.vfs.read_text(p)) for n, p in files] if rest else [("", stdin)]
        lines, label = [], len(sources) > 1 or bool(flags & {"r", "R"})
        for name, text in sources:
            hits = [(n, l) for n, l in enumerate(text.splitlines(), 1) if bool(regex.search(l[:5000])) != ("v" in flags)]
            if "l" in flags:
                lines += [name] if hits else []
            elif "c" in flags:
                lines.append(f"{name}:{len(hits)}" if label else str(len(hits)))
            else:
                lines += [(f"{name}:" if label else "") + (f"{n}:" if "n" in flags else "") + l for n, l in hits]
        return Out("".join(l + "\n" for l in lines), code=0 if lines else 1)

    async def _slice(self, args, stdin, tail: bool):
        args = [f"-n{a[1:]}" if re.fullmatch(r"-\d+", a) else a for a in args]
        _, values, names = split_flags(args, "nc")
        count = int(values.get("n", "10").lstrip("+-"))
        return self._each(names, stdin, lambda t: "".join((t.splitlines(True)[-count:] if count else []) if tail else t.splitlines(True)[:count]))

    async def cmd_head(self, args, stdin):
        return await self._slice(args, stdin, False)

    async def cmd_tail(self, args, stdin):
        return await self._slice([a for a in args if a not in ("-f", "-F")], stdin, True)

    async def cmd_wc(self, args, stdin):
        flags, _, names = split_flags(args)
        def count(text):
            numbers = {"l": text.count("\n"), "w": len(text.split()), "c": len(text.encode())}
            return " ".join(str(numbers[k]) for k in "lwc" if not flags or k in flags) + "\n"
        return self._each(names, stdin, count)

    async def cmd_sort(self, args, stdin):
        flags, _, names = split_flags(args, "kt")
        def order(text):
            lines = text.splitlines()
            lines = sorted(set(lines) if "u" in flags else lines, reverse="r" in flags,
                           key=(lambda l: float((re.match(r"\s*(-?[\d.]+)", l) or [0, 0])[1])) if "n" in flags else None)
            return "".join(l + "\n" for l in lines)
        return self._each(names, stdin, order)

    async def cmd_uniq(self, args, stdin):
        flags, _, names = split_flags(args)
        def squeeze(text):
            groups: list[list] = []
            for line in text.splitlines():
                if groups and groups[-1][1] == line:
                    groups[-1][0] += 1
                else:
                    groups.append([1, line])
            return "".join((f"{n:7d} {l}\n" if "c" in flags else l + "\n") for n, l in groups)
        return self._each(names, stdin, squeeze)

    async def cmd_cut(self, args, stdin):
        _, values, names = split_flags(args, "dfc")
        numbers = [int(n) for n in re.findall(r"\d+", values.get("f", "1"))]
        sep = values.get("d", "\t")
        return self._each(names, stdin, lambda t: "".join(sep.join(p[n - 1] for n in numbers if n <= len(p)) + "\n" for p in (l.split(sep) for l in t.splitlines())))

    async def cmd_base64(self, args, stdin):
        flags, _, names = split_flags(args, "w")
        if flags & {"d", "decode"}:
            return self._each(names, stdin, lambda t: base64.b64decode(t).decode("utf-8", "replace"))
        return self._each(names, stdin, lambda t: base64.b64encode(t.encode()).decode() + "\n")

    async def cmd_md5sum(self, args, stdin):
        return self._digest("md5", args, stdin)

    async def cmd_sha256sum(self, args, stdin):
        return self._digest("sha256", args, stdin)

    def _digest(self, kind, names, stdin):
        rows = [(hashlib.new(kind, stdin.encode()).hexdigest(), "-")] if not names else []
        for name in names:
            self.read(name)
            rows.append((hashlib.new(kind, self.vfs.read(self.path(name))).hexdigest(), name))
        return Out("".join(f"{h}  {n}\n" for h, n in rows))

    # -- system ----------------------------------------------------------------------
    async def cmd_whoami(self, args, stdin):
        return Out(self.user + "\n")

    async def cmd_id(self, args, stdin):
        user = args[0] if args else self.user
        account = self.company.directory.users.get(user)
        if not account and user not in ("root", "www-data", "postgres"):
            return Out(err=f"id: '{user}': no such user\n", code=1)
        groups = sorted(account.roles) if account else [user]
        return Out(f"uid={self.uid(user)}({user}) gid={self.uid(user)}({user}) groups={','.join(groups)}\n")

    async def cmd_groups(self, args, stdin):
        return Out(" ".join(self.groups()) + "\n")

    async def cmd_hostname(self, args, stdin):
        return Out((self.host.ip if "-I" in args else self.host.name) + "\n")

    async def cmd_uname(self, args, stdin):
        return Out(f"Linux {self.host.name} 6.1.0-28-amd64 #1 SMP Debian 6.1.119-1 x86_64 GNU/Linux\n" if args else "Linux\n")

    async def cmd_date(self, args, stdin):
        return Out(time.strftime(args[0][1:] if args and args[0].startswith("+") else "%a %d %b %H:%M:%S %Z %Y") + "\n")

    async def cmd_uptime(self, args, stdin):
        minutes = int((time.time() - self.host.booted) / 60)
        return Out(f" {time.strftime('%H:%M:%S')} up {minutes} min,  {len(self._here())} users,  load average: 0.08, 0.03, 0.01\n")

    def _here(self):
        return [s for s in self.company.sessions.items.values() if s.host == self.host.name and s.service == "ssh"]

    async def cmd_who(self, args, stdin):
        return Out("".join(f"{s.user:<14} pts/{n}  {time.strftime('%Y-%m-%d %H:%M', time.localtime(s.started))} ({s.src})\n" for n, s in enumerate(self._here())))

    cmd_w = cmd_who

    async def cmd_last(self, args, stdin):
        users = [u for u in self.company.directory.users.values() if u.last_login]
        rows = [[u.username, human_time(u.last_login)] for u in sorted(users, key=lambda u: -u.last_login)[:15]]
        return Out(table(rows))

    async def cmd_ps(self, args, stdin):
        rows = [["USER", "PID", "STARTED", "COMMAND"]]
        rows += [[p.user, p.pid, time.strftime("%H:%M", time.localtime(p.started)), p.command] for p in self.host.processes.values()]
        return Out(table(rows + [[self.user, 9999, time.strftime("%H:%M"), "ps"]]))

    cmd_top = cmd_ps

    async def cmd_kill(self, args, stdin):
        for pid in (int(a) for a in args if a.isdigit()):
            process = self.host.processes.get(pid)
            if not process:
                return Out(err=f"bash: kill: ({pid}) - No such process\n", code=1)
            if self.user not in ("root", process.user):
                return Out(err=f"bash: kill: ({pid}) - Operation not permitted\n", code=1)
            if process.service:
                await self._service(process.service, "stop")
            else:
                self.host.processes.pop(pid, None)
        return Out()

    async def _service(self, name: str, action: str) -> None:
        service = self.host.services[name]
        self.host.log.syslog("syslog", "systemd", f"{'Stopping' if action == 'stop' else 'Starting'} {name} by {self.user}", 1)
        if action in ("stop", "restart"):
            await service.stop()
        if action in ("start", "restart"):
            await service.start()

    async def cmd_systemctl(self, args, stdin):
        action = args[0] if args else "list-units"
        services = self.host.services
        if action in ("list-units", "status") and len(args) < 2:
            return Out(table([["UNIT", "ACTIVE"]] + [[f"{n}.service", "running" if s.running else "dead"] for n, s in services.items()]))
        name = args[1].removesuffix(".service")
        if name not in services:
            return Out(err=f"Unit {name}.service could not be found.\n", code=4)
        if action == "status":
            return Out(f"{name}.service - Active: {'active (running)' if services[name].running else 'inactive (dead)'}\n")
        if action not in ("start", "stop", "restart"):
            return Out(err=f"Unknown command verb {action}.\n", code=1)
        if self.user != "root":
            return Out(err=f"Failed to {action} {name}.service: Interactive authentication required.\n", code=1)
        await self._service(name, action)
        return Out()

    async def cmd_df(self, args, stdin):
        return Out("Filesystem      Size  Used Avail Use% Mounted on\n/dev/sda1        80G   21G   55G  28% /\n")

    async def cmd_free(self, args, stdin):
        return Out("               total        used        free\nMem:         8123456     2104312     4711020\nSwap:              0           0           0\n")

    async def cmd_env(self, args, stdin):
        return Out("".join(f"{k}={v}\n" for k, v in self.env.items()))

    async def cmd_export(self, args, stdin):
        for item in args:
            key, _, value = item.partition("=")
            self.env[key] = value
        return Out()

    async def cmd_history(self, args, stdin):
        path = f"{self.home()}/.bash_history"
        if "-c" in args:
            self.history.clear()
            if self.vfs.exists(path):
                self.vfs.remove(path)
            return Out()
        lines = self.vfs.read_text(path).splitlines() if self.vfs.exists(path) else []
        return Out("".join(f"{n:5d}  {l}\n" for n, l in enumerate(lines, 1)))

    async def cmd_sleep(self, args, stdin):
        await nap(float(args[0]))
        return Out()

    async def cmd_true(self, args, stdin):
        return Out()

    async def cmd_false(self, args, stdin):
        return Out(code=1)

    async def cmd_exit(self, args, stdin):
        raise ShellExit

    cmd_logout = cmd_exit

    async def cmd_clear(self, args, stdin):
        return Out("\x1b[2J\x1b[H")

    async def cmd_which(self, args, stdin):
        found = [a for a in args if self.find(a)]
        return Out("".join(BUILTIN_PATHS.get(a, f"/usr/bin/{a}") + "\n" for a in found), code=0 if found else 1)

    async def cmd_help(self, args, stdin):
        names = sorted(n[4:] for n in dir(self) if n.startswith("cmd_"))
        return Out("Available commands:\n  " + "  ".join(names) + "\n")

    async def cmd_bash(self, args, stdin):
        if args and args[0] == "-c":
            return await self._sub(args[1])
        if args:
            return await self._sub(self.read(args[0]))
        if stdin:
            return await self._sub(stdin)
        return await self._nested(self.user) if self.io.interactive else Out()

    cmd_sh = cmd_bash

    async def _sub(self, script: str) -> Out:
        keep = self.cwd, dict(self.env)
        try:
            return await self.execute(script)
        except ShellExit:
            return Out(code=self.code)
        finally:
            self.cwd, self.env = keep

    def find(self, name):
        if "/" in name:
            path = self.path(name)
            if self.vfs.exists(path) and not self.vfs.is_dir(path):
                async def run_script(args, stdin):
                    if not self.vfs.can(self.user, path, "x"):
                        return Out(err=f"bash: {name}: Permission denied\n", code=126)
                    return await self._sub(self.read(name))
                return run_script
            name = posixpath.basename(name) if name in BUILTIN_PATHS.values() or name.startswith("/usr/bin/") else ""
        return super().find(name) if name else None

    def not_found(self, name):
        return Out(err=f"bash: {name}: command not found\n", code=127)

    async def dispatch(self, argv, stdin):
        if len(argv) == 1 and (match := re.fullmatch(r"([A-Za-z_]\w*)=(.*)", argv[0], re.S)):
            self.env[match[1]] = match[2]
            return Out()
        return await super().dispatch(argv, stdin)

    async def cmd_crontab(self, args, stdin):
        path = f"/var/spool/cron/{self.user}"
        if "-l" in args:
            return Out(self.vfs.read_text(path)) if self.vfs.exists(path) else Out(err=f"no crontab for {self.user}\n", code=1)
        if "-r" in args:
            self.vfs.remove(path)
            return Out()
        text = stdin if not args or args[0] == "-" else self.read(args[0])
        self.vfs.write(path, text, owner=self.user, mode=0o600)
        self.host.log.syslog("syslog", "crontab", f"({self.user}) REPLACE ({self.user})")
        return Out()

    # -- privilege -------------------------------------------------------------------
    def _sudo_rules(self) -> list[tuple[bool, list[str]]]:
        """Parse the host's own sudoers files: (needs password, commands)."""
        files = ["/etc/sudoers"] + ([f"/etc/sudoers.d/{e.name}" for e in self.vfs.list("/etc/sudoers.d")] if self.vfs.is_dir("/etc/sudoers.d") else [])
        names = {self.user} | {"%" + g for g in self.groups()}
        rules = []
        for file in files:
            for line in self.vfs.read_text(file).splitlines() if self.vfs.exists(file) else []:
                if match := re.match(r"(\S+)\s+ALL=\([^)]*\)\s*(NOPASSWD:)?\s*(.+)", line.strip()):
                    if match[1] in names:
                        rules.append((not match[2], [c.strip() for c in match[3].split(",")]))
        return rules

    async def cmd_sudo(self, args, stdin):
        flags, i = "", 0
        while i < len(args) and args[i].startswith("-"):
            flags += args[i][1:]
            i += 1
        command, rules = args[i:], self._sudo_rules()
        if "l" in flags:
            if not rules and self.user != "root":
                return Out(err=f"Sorry, user {self.user} may not run sudo on {self.host.name}.\n", code=1)
            return Out(f"User {self.user} may run the following commands on {self.host.name}:\n" +
                       "".join(f"    (root) {'' if ask else 'NOPASSWD: '}{', '.join(c)}\n" for ask, c in rules))
        if not command:
            command = ["bash"]
        path = command[0] if "/" in command[0] else BUILTIN_PATHS.get(command[0], f"/usr/bin/{command[0]}")
        match = next(((ask, c) for ask, c in rules if "ALL" in c or path in [x.split()[0] for x in c]), None)
        log = lambda result: self.host.log.syslog("auth.log", "sudo", f"{self.user} : {result}TTY=pts/0 ; PWD={self.cwd} ; USER=root ; COMMAND={path} {' '.join(command[1:])}")
        if self.user != "root":
            if match is None:
                log("command not allowed ; ")
                return Out(err=f"{self.user} is not allowed to execute '{' '.join(command)}' as root on {self.host.name}.\n", code=1)
            if match[0] and not await self._confirm(f"[sudo] password for {self.user}: ", stdin if "S" in flags else None):
                log("incorrect password attempt ; ")
                return Out(err="sudo: a valid password is required\n", code=1)
        log("")
        if command in (["bash"], ["sh"], ["su"], ["/bin/bash"]) and self.io.interactive:
            return await self._nested("root")
        before, self.user = self.user, "root"
        try:
            return await self.dispatch(command, stdin)
        finally:
            self.user = before

    async def _confirm(self, prompt: str, given: str | None) -> bool:
        password = given.split("\n")[0] if given else await self.io.readline(prompt, echo=False)
        return bool(password and self.account and password_matches(password, self.account.password))

    async def _nested(self, user: str) -> Out:
        shell = LinuxShell(self.company, self.host, user, self.src, self.io, cwd=self.cwd if user == self.user else None)
        shell.depth = self.depth
        await shell.interact()
        return Out()

    async def cmd_su(self, args, stdin):
        names = [a for a in args if not a.startswith("-")]
        user = names[0] if names else "root"
        if self.user != "root":
            password = await self.io.readline("Password: ", echo=False)
            result = self.company.directory.authenticate(user, password or "", "ssh", self.host.name, self.src) if user != "root" else None
            if not result:
                self.host.log.syslog("auth.log", "su", f"FAILED SU (to {user}) {self.user} on pts/0")
                return Out(err="su: Authentication failure\n", code=1)
        self.host.log.syslog("auth.log", "su", f"(to {user}) {self.user} on pts/0")
        return await self._nested(user) if self.io.interactive else Out()

    async def cmd_passwd(self, args, stdin):
        old = await self.io.readline("Current password: ", echo=False)
        new = await self.io.readline("New password: ", echo=False)
        try:
            self.company.directory.change_password(self.user, old or "", new or "")
        except DirectoryError as problem:
            return Out(err=f"passwd: {problem}\n", code=1)
        self.host.log.syslog("auth.log", "passwd", f"password changed for {self.user}")
        return Out("passwd: password updated successfully\n")

    # -- network -----------------------------------------------------------------------
    async def cmd_ip(self, args, stdin):
        return Out(f"1: lo: <LOOPBACK,UP> mtu 65536\n    inet 127.0.0.1/8 scope host lo\n2: eth0: <BROADCAST,MULTICAST,UP> mtu 1500\n    inet {self.host.ip}/24 scope global eth0\n")

    cmd_ifconfig = cmd_ip

    async def cmd_ss(self, args, stdin):
        rows = [["State", "Local", "Peer"]] + [["LISTEN", f"{self.host.ip}:{p}", "*:*"] for s in self.host.services.values() if s.running for p in s.ports]
        rows += [["ESTAB", f"{self.net.ip_of[c.dst]}:{c.port}", c.src] for c in self.net.live_connections() if c.dst == self.host.name or c.src == self.host.ip]
        return Out(table(rows))

    cmd_netstat = cmd_ss

    async def cmd_ping(self, args, stdin):
        name = split_flags(args, "cWi")[2][0]
        ip = self.net.resolve(name)
        if not ip:
            return Out(err=f"ping: {name}: Name or service not known\n", code=2)
        target = self.net.name_of[ip]
        up = target not in self.net.down and target not in self.net.isolated and self.host.name not in self.net.isolated
        lines = [f"PING {name} ({ip}) 56(84) bytes of data."]
        lines += [f"64 bytes from {ip}: icmp_seq={n} ttl=64 time={random.uniform(0.2, 1.4):.2f} ms" for n in (1, 2, 3)] if up else []
        lines += ["", f"--- {name} ping statistics ---", f"3 packets transmitted, {3 if up else 0} received, {0 if up else 100}% packet loss"]
        return Out("\n".join(lines) + "\n", code=0 if up else 1)

    async def cmd_nslookup(self, args, stdin):
        names = [a for a in args if not a.startswith(("-", "@", "+"))]
        kind = names.pop().upper() if len(names) > 1 and names[-1].upper() in ("A", "MX", "TXT", "PTR", "SRV", "NS") else "A"
        name = names[0] if "." in names[0] else f"{names[0]}.{self.company.domain}"
        answers = await clients.dns_lookup(self.net, self.host.ip, name, kind)
        if not answers:
            return Out(f"** server can't find {name}: NXDOMAIN\n", code=1)
        return Out("".join(f"{name}\t{kind}\t{a}\n" for a in answers))

    cmd_dig = cmd_host = cmd_nslookup

    async def cmd_curl(self, args, stdin):
        flags, values, rest = split_flags(["-L" if a == "--location" else a for a in args], "XHdouAbm")
        headers, i = {}, 0
        for i, arg in enumerate(args[:-1]):
            if arg == "-H" and ":" in args[i + 1]:
                key, value = args[i + 1].split(":", 1)
                headers[key.strip()] = value.strip()
        if "u" in values:
            headers["Authorization"] = "Basic " + base64.b64encode(values["u"].encode()).decode()
        if "A" in values:
            headers["User-Agent"] = values["A"]
        if "b" in values:
            headers["Cookie"] = values["b"]
        body = values.get("d", "")
        if body.startswith("@"):
            body = self.read(body[1:])
        if body:
            headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
        method = values.get("X") or ("HEAD" if "I" in flags else "POST" if body else "GET")
        answer = await clients.http(self.net, self.host.ip, method, rest[0], headers, body.encode())
        text = answer.text
        if flags & {"i", "I"}:
            text = f"HTTP/1.1 {answer.status} {answer.reason}\n" + "".join(f"{k}: {v}\n" for k, v in answer.headers) + "\n" + text
        if "o" in values:
            self.write(values["o"], text)
            return Out()
        return Out(text)

    async def cmd_wget(self, args, stdin):
        _, values, rest = split_flags(args, "O")
        answer = await clients.http(self.net, self.host.ip, "GET", rest[0], {"User-Agent": "Wget/1.21.3"})
        if answer.status >= 400:
            return Out(err=f"ERROR {answer.status}: {answer.reason}.\n", code=8)
        name = values.get("O") or posixpath.basename(rest[0].split("?")[0]) or "index.html"
        if name == "-":
            return Out(answer.text)
        self.write(name, answer.text)
        return Out(err=f"'{name}' saved [{len(answer.body)}]\n")

    async def cmd_nc(self, args, stdin):
        flags, values, rest = split_flags(args, "w")
        host, spec = rest[0], rest[1]
        low, _, high = spec.partition("-")
        lines, any_open = [], False
        for port in range(int(low), min(int(high or low), int(low) + 1023) + 1):
            try:
                reader, writer = await self.net.connect(self.host.ip, host, port)
            except NetError as problem:
                if not high or "refused" not in str(problem):
                    lines.append(f"nc: {problem}\n")
                if "resolve" in str(problem):
                    break
                continue
            any_open = True
            if "z" in flags:
                lines.append(f"Connection to {host} {port} port [tcp] succeeded!\n")
            else:
                import asyncio
                writer.write(stdin.replace("\n", "\r\n").encode())
                try:
                    lines.append((await asyncio.wait_for(reader.read(65536), 2)).decode("utf-8", "replace"))
                except (asyncio.TimeoutError, ConnectionError):
                    pass
            writer.close()
        return Out("".join(lines), code=0 if any_open else 1)

    async def cmd_psql(self, args, stdin):
        _, values, rest = split_flags(args, "hUdcp")
        password = self.env.get("PGPASSWORD") or await self.io.readline(f"Password for user {values.get('U', self.user)}: ", echo=False) or ""
        host, user, database = values.get("h", "db01"), values.get("U", self.user), values.get("d") or (rest[0] if rest else "erp")

        async def run(query: str) -> str:
            query = {"\\dt": "SELECT table_name FROM information_schema.tables", "\\l": "SELECT datname FROM pg_database"}.get(query.strip(), query)
            try:
                results = await clients.pg_query(self.net, self.host.ip, host, user, password, database, query, "psql")
            except clients.PgError as problem:
                return f"ERROR:  {problem}\n"
            return "".join((table([r.columns] + [["" if v is None else v for v in row] for row in r.rows]) + f"({len(r.rows)} rows)\n") if r.columns else r.tag + "\n" for r in results)

        if "c" in values or stdin:
            text = await run(values.get("c") or stdin)
            return Out(text, code=1 if text.startswith("ERROR") else 0)
        while (line := await self.io.readline(f"{database}=> ")) is not None and line.strip() not in ("\\q", "exit", "quit"):
            if line.strip():
                await self.io.write(await run(line))
        return Out()

    async def cmd_redis_cli(self, args, stdin):
        _, values, rest = split_flags(args, "hp")
        answer = await clients.redis(self.net, self.host.ip, values.get("h", "cache01"), *(rest or ["PING"]))
        if isinstance(answer, Exception):
            return Out(f"(error) {answer}\n", code=1)
        if isinstance(answer, list):
            return Out("".join(f'{n}) "{a}"\n' for n, a in enumerate(answer, 1)) or "(empty array)\n")
        return Out("(nil)\n" if answer is None else f"{answer}\n")

    async def cmd_ssh(self, args, stdin):
        import asyncssh

        _, values, rest = split_flags(args, "iplo")
        user, _, host = rest[0].rpartition("@")
        user = user or values.get("l") or self.user
        keys = []
        if "i" in values:
            try:
                keys = [asyncssh.import_private_key(self.read(values["i"]))]
            except (asyncssh.KeyImportError, ValueError):
                return Out(err=f"Load key \"{values['i']}\": invalid format\n", code=255)
        ip = self.net.target(self.host.ip, host, int(values.get("p", 22)))

        shell = self

        class Prompts(asyncssh.SSHClient):
            def kbdint_auth_requested(self):
                return ""

            async def kbdint_challenge_received(self, name, instructions, lang, prompts):
                answers = []
                for text, echo in prompts:
                    answer = await shell.io.readline(f"({user}@{host}) {text}", echo=echo)
                    if answer is None:
                        return None
                    answers.append(answer)
                return answers

        try:
            async with asyncssh.connect(ip, int(values.get("p", 22)), local_addr=(self.host.ip, 0), username=user, known_hosts=None, config=None,
                                        client_keys=keys or None, agent_path=None, client_factory=Prompts, connect_timeout=15,
                                        login_timeout=90) as connection:
                if len(rest) > 1 or not self.io.interactive:
                    done = await connection.run(" ".join(rest[1:]) or stdin, input=stdin or "")
                    return Out(done.stdout, done.stderr, done.exit_status or 0)
                await self._remote_shell(connection)
                return Out(f"Connection to {host} closed.\n")
        except asyncssh.PermissionDenied:
            return Out(err=f"{user}@{host}: Permission denied (publickey,keyboard-interactive).\n", code=255)
        except (asyncssh.Error, OSError) as problem:
            return Out(err=f"ssh: connect to host {host}: {getattr(problem, 'reason', None) or problem}\n", code=255)

    async def _remote_shell(self, connection) -> None:
        """Line-based relay: the remote prompt is read, shown, and answered."""
        import asyncio

        process = await connection.create_process()
        done = asyncio.Event()

        async def show() -> None:
            while data := await process.stdout.read(65536):
                await self.io.write(data)
            done.set()

        reader = asyncio.create_task(show())
        try:
            while not done.is_set():
                line = asyncio.ensure_future(self.io.readline(""))
                finished = asyncio.ensure_future(done.wait())
                await asyncio.wait({line, finished}, return_when=asyncio.FIRST_COMPLETED)
                finished.cancel()
                if not line.done():
                    line.cancel()
                    break
                text = line.result()
                if text is None:
                    break
                process.stdin.write(text + "\n")
                if text.strip() in ("exit", "logout"):
                    await asyncio.wait({asyncio.ensure_future(done.wait())}, timeout=2)
        finally:
            reader.cancel()
            process.close()
