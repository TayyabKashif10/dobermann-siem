"""Command line of the firewall and the core switch. Changes take effect on the live network."""
from __future__ import annotations

import time

from ..core.fabric import Rule
from .base import ShellIO, table


class DeviceCli:
    def __init__(self, company, host, user: str, src: str, io: ShellIO, may_configure: bool) -> None:
        self.company, self.host, self.user, self.src, self.io = company, host, user, src, io
        self.may_configure = may_configure
        self.configuring, self.interface = False, ""
        self.is_firewall = host.name == "fw01"

    def prompt(self) -> str:
        return self.host.name + ("(config-if)" if self.interface else "(config)" if self.configuring else "") + "# "

    def ports(self) -> list[tuple[str, str]]:
        """Switch port -> attached host, in inventory order."""
        return [(f"Gi1/0/{n}", name) for n, name in enumerate((h for h in self.company.hosts if h != self.host.name), 1)]

    async def interact(self) -> None:
        while (line := await self.io.readline(self.prompt())) is not None:
            words = line.split()
            if not words:
                continue
            self.host.log.syslog("device.log", "cli", f"user={self.user} src={self.src} cmd=\"{' '.join(words)[:300]}\"")
            if words[0].lower() in ("exit", "quit", "end"):
                if self.interface:
                    self.interface = ""
                elif self.configuring:
                    self.configuring = False
                else:
                    return
                continue
            await self.io.write(self.run([w.lower() for w in words], words) + "\n")

    def run(self, words: list[str], original: list[str]) -> str:
        head = words[0]
        if head in ("?", "help"):
            return ("show version | interfaces | mac | running-config | logging | access-list\nconfigure terminal\n"
                    + ("permit|deny <from> <to> <port,port|any> [note]\nno rule <number>" if self.is_firewall
                       else "interface <port>, then shutdown | no shutdown") + "\nwrite memory\nexit")
        if head in ("enable", "write"):
            return "" if head == "enable" else "Building configuration... [OK]"
        if head == "show":
            return self.show(words[1] if len(words) > 1 else "")
        if head.startswith("conf"):
            if not self.may_configure:
                return "% Permission denied"
            self.configuring = True
            return ""
        if not self.configuring:
            return "% Unknown command, or enter configuration mode first"
        return self.configure_firewall(words, original) if self.is_firewall else self.configure_switch(words)

    def show(self, topic: str) -> str:
        fabric = self.company.fabric
        if topic.startswith("ver"):
            return f"Brackenfield {self.host.role}, software 12.4(25), uptime {int((time.time() - self.host.booted) / 60)} minutes"
        if topic.startswith(("int", "mac")) and not self.is_firewall:
            rows = [["Port", "Host", "Address", "Status"]]
            for port, name in self.ports():
                status = "shutdown" if name in fabric.isolated else "notconnect" if name in fabric.down else "connected"
                rows.append([port, name, fabric.ip_of[name], status])
            return table(rows).rstrip()
        if topic.startswith(("acc", "run", "rule")) and self.is_firewall:
            rows = [["#", "Action", "From", "To", "Ports", "Note"]]
            for n, r in enumerate(fabric.rules, 1):
                rows.append([n, r.action, r.src, r.dst, r.ports if r.ports == "any" else ",".join(map(str, r.ports)), r.note])
            return table(rows).rstrip() + "\nEverything else is dropped."
        if topic.startswith("run"):
            shut = [p for p, n in self.ports() if n in fabric.isolated]
            return f"hostname {self.host.name}\n" + "".join(f"interface {p}\n shutdown\n" for p in shut) + "end"
        if topic.startswith("log"):
            file = "/var/log/device.log"
            return "\n".join(self.host.vfs.read_text(file).splitlines()[-20:]) if self.host.vfs.exists(file) else ""
        return "% Invalid input"

    def configure_switch(self, words: list[str]) -> str:
        if words[0].startswith("int") and len(words) > 1:
            found = next((p for p, n in self.ports() if p.lower() == words[1] or n == words[1]), None)
            if not found:
                return "% Invalid interface"
            self.interface = found
            return ""
        if not self.interface or words not in (["shutdown"], ["no", "shutdown"]):
            return "% Invalid input"
        name = dict(self.ports())[self.interface]
        self.company.fabric.isolate(name, words == ["shutdown"])
        return f"%LINK-5-CHANGED: Interface {self.interface} ({name}), changed state to {'administratively down' if words == ['shutdown'] else 'up'}"

    def configure_firewall(self, words: list[str], original: list[str]) -> str:
        try:
            if words[0] in ("permit", "deny"):
                add_rule(self.company, words[0], words[1], words[2], words[3], " ".join(original[4:]) or f"added by {self.user}")
                return "Rule added at position 1"
            if words[:2] == ["no", "rule"]:
                remove_rule(self.company, int(words[2]))
                return "Rule removed"
        except (IndexError, ValueError) as problem:
            return f"% Invalid input: {problem}"
        return "% Invalid input"


def add_rule(company, action: str, src: str, dst: str, ports: str, note: str = "") -> None:
    known = {"any", *company.fabric.zones, *company.hosts}
    if action not in ("permit", "deny") or src not in known or dst not in known:
        raise ValueError("use zone names, host names or 'any'")
    listed = "any" if ports == "any" else [int(p) for p in ports.split(",")]
    if listed != "any" and not all(0 < p < 65536 for p in listed):
        raise ValueError("port out of range")
    company.fabric.rules.insert(0, Rule(src, dst, listed, action, note[:80]))
    company.save_rules()


def remove_rule(company, number: int) -> None:
    if not 1 <= number <= len(company.fabric.rules):
        raise ValueError("no such rule")
    del company.fabric.rules[number - 1]
    company.save_rules()
