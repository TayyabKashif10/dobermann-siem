"""The Windows command prompt found on employee desktops."""
from __future__ import annotations

import base64
import binascii
import random
import re
import time

from ..core import clients
from ..core.fabric import NetError
from ..core.hostlog import WINDOWS_LOG
from ..core.vfs import VfsError
from .base import Out, Shell, ShellExit, nap, table

DOMAIN = "BRACKENFIELD"


class WindowsShell(Shell):
    escape, single_quotes, substitution = "^", False, False
    prefix = "cmd"
    fold_case = True

    def __init__(self, company, host, user, src="-", io=None, password: str = "") -> None:
        super().__init__(company, host, user, src, io)
        self.password = password                     # kept for single sign-on to file shares
        home = self.home()
        if not self.vfs.exists(home):
            for folder in ("", "/Desktop", "/Documents", "/Downloads"):
                self.vfs.mkdir(home + folder, user, 0o700 if not folder else 0o755)
        self.cwd = home
        self.links: dict[str, clients.JsonLink] = {}

    @property
    def account(self):
        return self.company.directory.users.get(self.user)

    def is_admin(self) -> bool:
        return self.company.policy.authorize(self.account, "sudo", self.host.name, quiet=True)

    def home(self) -> str:
        return f"/C/Users/{self.user}"

    def prompt(self) -> str:
        return self.vfs.display(self.cwd) + ">"

    def record(self, argv: list[str]) -> None:
        self.host.log.windows(4688, SubjectUserName=self.user, SubjectDomainName=DOMAIN, NewProcessName=argv[0],
                              CommandLine=" ".join(argv)[:600], ParentProcessName="cmd.exe", IpAddress=self.src)

    def not_found(self, name: str) -> Out:
        return Out(err=f"'{name}' is not recognized as an internal or external command,\noperable program or batch file.\n", code=9009)

    def readable(self, path: str) -> bool:
        return self.is_admin() or super().readable(path)

    def writable(self, path: str) -> bool:
        if self.is_admin():
            return True
        return super().writable(path) or path.startswith("/C/Users/Public/")

    async def substitute(self, text: str) -> str:
        known = {"USERNAME": self.user, "COMPUTERNAME": self.host.name.upper(), "USERPROFILE": self.vfs.display(self.home()),
                 "USERDOMAIN": DOMAIN, "ERRORLEVEL": str(self.code), "TEMP": self.vfs.display(self.home()) + "\\Temp", **self.env}
        return re.sub(r"%(\w+)%", lambda m: known.get(m[1].upper(), m[0]), text)

    def find(self, name: str):
        return super().find(re.sub(r"\.exe$", "", name, flags=re.I))

    # -- network paths -----------------------------------------------------------------
    @staticmethod
    def unc(name: str) -> tuple[str, str, str] | None:
        """\\\\files01\\finance\\a\\b.txt -> ('files01', 'finance', 'a/b.txt')"""
        match = re.match(r"^\\\\([^\\/]+)(?:[\\/]+([^\\/]+))?[\\/]*(.*)$", name)
        return (match[1], match[2] or "", match[3].replace("\\", "/")) if match else None

    async def share(self, host: str) -> clients.JsonLink:
        link = self.links.get(host)
        if link is None or link.writer.is_closing():
            link = self.links[host] = await clients.smb_connect(self.net, self.host.ip, host, self.user, self.password)
        return link

    def close(self) -> None:
        for link in self.links.values():
            link.close()

    async def list_folder(self, name: str) -> list[dict]:
        """Shared by `dir` and the desktop's file explorer."""
        if target := self.unc(name):
            link = await self.share(target[0])
            if not target[1]:
                return [{"name": s, "dir": True, "size": 0, "mtime": 0} for s in (await link.ask(op="shares"))["shares"]]
            return (await link.ask(op="list", share=target[1], path=target[2]))["entries"]
        path = self.path(name)
        if not self.vfs.is_dir(path):
            raise VfsError("The system cannot find the path specified.")
        if not self.readable(path):
            raise VfsError("Access is denied.")
        return [{"name": e.name, "dir": e.is_dir, "size": e.size, "mtime": e.mtime} for e in self.vfs.list(path)]

    async def read_file(self, name: str) -> bytes:
        if target := self.unc(name):
            answer = await (await self.share(target[0])).ask(op="read", share=target[1], path=target[2])
            return base64.b64decode(answer["data"])
        path = self.path(name)
        if not self.vfs.exists(path):
            raise VfsError("The system cannot find the file specified.")
        if not self.readable(path):
            raise VfsError("Access is denied.")
        return self.vfs.read(path)

    async def write_file(self, name: str, data: bytes) -> None:
        if target := self.unc(name):
            await (await self.share(target[0])).ask(op="write", share=target[1], path=target[2], data=base64.b64encode(data).decode())
            return
        path = self.path(name)
        if not self.vfs.is_dir(path.rpartition("/")[0] or "/"):
            raise VfsError("The system cannot find the path specified.")
        if not self.writable(path):
            raise VfsError("Access is denied.")
        self.vfs.write(path, data, owner=self.user)

    # -- files -----------------------------------------------------------------------------
    @staticmethod
    def names(args: list[str]) -> list[str]:
        return [a for a in args if not re.fullmatch(r"/[A-Za-z](:.*)?", a)]

    async def cmd_dir(self, args, stdin):
        name = (self.names(args) or ["."])[0]
        entries = await self.list_folder(name)
        shown = name if self.unc(name) else self.vfs.display(self.path(name))
        if any(a.lower() == "/b" for a in args):
            return Out("".join(e["name"] + "\n" for e in entries))
        lines = [f" Directory of {shown}\n\n"]
        for e in entries:
            stamp = time.strftime("%d/%m/%Y  %H:%M", time.localtime(e["mtime"])) if e["mtime"] else " " * 17
            lines.append(f"{stamp}    {'<DIR>         ' if e['dir'] else str(e['size']).rjust(14)} {e['name']}\n")
        lines.append(f"{sum(not e['dir'] for e in entries):16} File(s)\n{sum(e['dir'] for e in entries):16} Dir(s)\n")
        return Out("".join(lines))

    cmd_ls = cmd_dir

    async def cmd_cd(self, args, stdin):
        names = self.names(args)
        if not names:
            return Out(self.vfs.display(self.cwd) + "\n")
        path = self.path(names[0])
        if not self.vfs.is_dir(path):
            return Out(err="The system cannot find the path specified.\n", code=1)
        if not self.readable(path):
            return Out(err="Access is denied.\n", code=1)
        self.cwd = path
        return Out()

    cmd_chdir = cmd_cd

    async def cmd_type(self, args, stdin):
        return Out("".join([(await self.read_file(n)).decode("utf-8", "replace") for n in self.names(args)]))

    cmd_more = cmd_type

    async def cmd_copy(self, args, stdin):
        source, target = self.names(args)[:2]
        data = await self.read_file(source)
        leaf = re.split(r"[\\/]", source)[-1]
        remote = self.unc(target)
        if (remote and ("." not in remote[2].rpartition("/")[2])) or (not remote and self.vfs.is_dir(self.path(target))):
            target = target.rstrip("\\/") + "\\" + leaf
        await self.write_file(target, data)
        return Out("        1 file(s) copied.\n")

    cmd_xcopy = cmd_robocopy = cmd_copy

    async def cmd_del(self, args, stdin):
        for name in self.names(args):
            if target := self.unc(name):
                await (await self.share(target[0])).ask(op="delete", share=target[1], path=target[2])
                continue
            path = self.path(name)
            if not self.vfs.exists(path):
                return Out(err=f"Could Not Find {self.vfs.display(path)}\n", code=1)
            if not self.writable(path):
                return Out(err="Access is denied.\n", code=1)
            self.vfs.remove(path, recursive=any(a.lower() == "/s" for a in args))
        return Out()

    cmd_erase = cmd_rmdir = cmd_rd = cmd_del

    async def cmd_mkdir(self, args, stdin):
        path = self.path(args[0])
        if not self.writable(path):
            return Out(err="Access is denied.\n", code=1)
        self.vfs.mkdir(path, self.user)
        return Out()

    cmd_md = cmd_mkdir

    async def cmd_echo(self, args, stdin):
        return Out(" ".join(args) + "\n")

    async def cmd_findstr(self, args, stdin):
        fold, names = any(a.lower() == "/i" for a in args), self.names(args)
        pattern, files = names[0], names[1:]
        texts = [stdin] if not files else [(await self.read_file(f)).decode("utf-8", "replace") for f in files]
        words = [w.lower() if fold else w for w in pattern.split()]
        lines = [l for t in texts for l in t.splitlines() if any(w in (l.lower() if fold else l) for w in words)]
        return Out("".join(l + "\n" for l in lines), code=0 if lines else 1)

    cmd_find = cmd_findstr

    # -- system ------------------------------------------------------------------------------
    async def cmd_whoami(self, args, stdin):
        text = f"{DOMAIN.lower()}\\{self.user}\n"
        if any(a.lower() in ("/groups", "/all") for a in args):
            text += "\nGROUP INFORMATION\n" + "".join(f"{DOMAIN}\\{r}\n" for r in sorted(self.account.roles))
        return Out(text)

    async def cmd_hostname(self, args, stdin):
        return Out(self.host.name + "\n")

    async def cmd_ver(self, args, stdin):
        return Out("\nMicrosoft Windows [Version 10.0.19045.5131] (simulated)\n")

    async def cmd_systeminfo(self, args, stdin):
        return Out(table([["Host Name:", self.host.name.upper()], ["OS Name:", "Microsoft Windows 10 Pro (simulated)"], ["Registered Owner:", self.host.owner],
                          ["System Boot Time:", time.strftime("%d/%m/%Y, %H:%M:%S", time.localtime(self.host.booted))],
                          ["Domain:", self.company.domain], ["IP address:", self.host.ip]]))

    async def cmd_ipconfig(self, args, stdin):
        return Out(f"\nEthernet adapter Ethernet0:\n\n   DNS Suffix  . . . . : {self.company.domain}\n   IPv4 Address. . . . : {self.host.ip}\n"
                   f"   Subnet Mask . . . . : 255.255.255.0\n   DNS Servers . . . . : {self.net.ip_of['dc01']}\n")

    async def cmd_set(self, args, stdin):
        if args and "=" in args[0]:
            key, value = " ".join(args).split("=", 1)
            self.env[key.upper()] = value
            return Out()
        return Out(f"USERNAME={self.user}\nCOMPUTERNAME={self.host.name.upper()}\nUSERDOMAIN={DOMAIN}\n" + "".join(f"{k}={v}\n" for k, v in self.env.items()))

    async def cmd_tasklist(self, args, stdin):
        return Out(table([["Image Name", "PID", "User"]] + [[p.command, p.pid, p.user] for p in self.host.processes.values()]))

    async def cmd_taskkill(self, args, stdin):
        wanted = args[[a.lower() for a in args].index("/pid") + 1] if "/pid" in [a.lower() for a in args] else args[-1]
        for pid, process in list(self.host.processes.items()):
            if str(pid) == wanted or process.command.lower() == wanted.lower():
                if process.user != self.user and not self.is_admin():
                    return Out(err="ERROR: Access is denied.\n", code=1)
                if process.service:
                    await self.host.services[process.service].stop()
                self.host.processes.pop(pid, None)
                self.host.log.windows(4689, SubjectUserName=self.user, ProcessName=process.command, ProcessId=pid)
                return Out(f"SUCCESS: The process with PID {pid} has been terminated.\n")
        return Out(err=f"ERROR: The process \"{wanted}\" not found.\n", code=128)

    async def cmd_net(self, args, stdin):
        topic, rest = (args[0].lower() if args else ""), self.names(args[1:])
        directory = self.company.directory
        if topic == "user":
            if not rest:
                return Out(f"User accounts for {DOMAIN}\n" + "".join(u.username + "\n" for u in directory.users.values() if u.kind != "service"))
            user = directory.get(rest[0])
            if not user:
                return Out(err="The user name could not be found.\n", code=2)
            return Out(table([["User name", user.username], ["Full Name", user.name], ["Account active", "Yes" if user.active() else "No"],
                              ["Department", user.dept], ["Global Group memberships", " ".join(sorted(user.roles))]]))
        if topic in ("group", "localgroup"):
            if not rest:
                return Out("".join(f"*{r}\n" for r in self.company.policy.roles))
            return Out("".join(u.username + "\n" for u in directory.by_role(rest[0].lower())))
        if topic == "view":
            host = (rest or ["files01"])[0].lstrip("\\")
            return Out("".join(f"{e['name']}\tDisk\n" for e in await self.list_folder(f"\\\\{host}")))
        if topic == "use":
            return Out("".join(f"OK  \\\\{h}\n" for h in self.links) or "There are no entries in the list.\n")
        return Out(err="The syntax of this command is: NET [ USER | GROUP | VIEW | USE ]\n", code=1)

    async def cmd_ping(self, args, stdin):
        name = [a for a in args if not a.startswith(("-", "/")) and not a.isdigit()][0]
        ip = self.net.resolve(name)
        if not ip:
            return Out(err=f"Ping request could not find host {name}.\n", code=1)
        up = self.net.name_of[ip] not in self.net.down | self.net.isolated
        reply = [f"Reply from {ip}: bytes=32 time={random.randint(1, 3)}ms TTL=64" if up else "Request timed out." for _ in range(4)]
        return Out(f"\nPinging {name} [{ip}] with 32 bytes of data:\n" + "\n".join(reply) + "\n", code=0 if up else 1)

    async def cmd_nslookup(self, args, stdin):
        name = args[0] if "." in args[0] else f"{args[0]}.{self.company.domain}"
        answers = await clients.dns_lookup(self.net, self.host.ip, name)
        return Out(f"Server:  dc01.{self.company.domain}\n\nName:    {name}\nAddress: {', '.join(answers)}\n") if answers else Out(err=f"*** can't find {name}: Non-existent domain\n", code=1)

    async def cmd_netstat(self, args, stdin):
        rows = [["Proto", "Local Address", "Foreign Address", "State"], ["TCP", f"{self.host.ip}:3389", "0.0.0.0:0", "LISTENING"]]
        rows += [["TCP", self.host.ip, f"{self.net.ip_of[c.dst]}:{c.port}", "ESTABLISHED"] for c in self.net.live_connections() if c.src == self.host.ip]
        rows += [["TCP", f"{self.host.ip}:{c.port}", c.src, "ESTABLISHED"] for c in self.net.live_connections() if c.dst == self.host.name]
        return Out(table(rows))

    async def cmd_curl(self, args, stdin):
        rest, output, i = [], None, 0
        while i < len(args):
            if args[i] == "-o":
                output, i = args[i + 1], i + 1
            elif not args[i].startswith("-"):
                rest.append(args[i])
            i += 1
        answer = await clients.http(self.net, self.host.ip, "GET", rest[0])
        if output:
            await self.write_file(output, answer.body)
            return Out()
        return Out(answer.text)

    async def cmd_schtasks(self, args, stdin):
        store = "/C/Windows/System32/Tasks/tasks.txt"
        lowered = [a.lower() for a in args]
        if "/create" in lowered:
            value = lambda key: args[lowered.index(key) + 1] if key in lowered else ""
            self.vfs.write(store, f"{value('/tn')}\t{value('/sc')}\t{value('/tr')}\t{self.user}\n", append=True)
            self.host.log.windows(4698, SubjectUserName=self.user, TaskName=value("/tn"), TaskContent=value("/tr"))
            return Out(f"SUCCESS: The scheduled task \"{value('/tn')}\" has successfully been created.\n")
        return Out(self.vfs.read_text(store) if self.vfs.exists(store) else "INFO: There are no scheduled tasks presently available.\n")

    async def cmd_wevtutil(self, args, stdin):
        if args and args[0].lower() in ("cl", "clear-log"):
            if not self.is_admin():
                return Out(err="Failed to clear log. Access is denied.\n", code=5)
            self.vfs.write(WINDOWS_LOG, "")
            self.host.log.windows(1102, SubjectUserName=self.user)
            return Out()
        return Out((await self.read_file("C:\\Windows\\System32\\winevt\\Logs\\Security.jsonl")).decode()[-20000:]) if self.is_admin() else Out(err="Access is denied.\n", code=5)

    async def cmd_powershell(self, args, stdin):
        """Runs the given text as an ordinary command line, decoding -enc first."""
        for i, arg in enumerate(args):
            if arg.lower().lstrip("-/") in ("enc", "e", "encodedcommand", "ec"):
                try:
                    return await self.execute(base64.b64decode(args[i + 1]).decode("utf-16-le"))
                except (binascii.Error, UnicodeDecodeError):
                    return Out(err="Cannot process the command because the encoded value is not valid.\n", code=1)
            if arg.lower().lstrip("-/") in ("c", "command"):
                return await self.execute(" ".join(args[i + 1:]))
        rest = [a for a in args if not a.startswith("-")]
        return await self.execute(" ".join(rest)) if rest else Out("Interactive PowerShell is not available here.\n")

    async def cmd_timeout(self, args, stdin):
        await nap(float([a for a in args if a.isdigit()][0]))
        return Out()

    async def cmd_cls(self, args, stdin):
        return Out("\x1b[2J\x1b[H")

    async def cmd_exit(self, args, stdin):
        raise ShellExit

    cmd_logoff = cmd_exit

    async def cmd_help(self, args, stdin):
        return Out("Available commands:\n  " + "  ".join(sorted(n[4:] for n in dir(self) if n.startswith("cmd_"))) + "\n")
