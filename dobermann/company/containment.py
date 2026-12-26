"""What the SIEM may do to the company: cut somebody off, and let them back in.

An account is disabled, which ends its sessions everywhere. An address or a workstation
is blocked at the firewall and its open connections are dropped. Kept on disk, because
a restart must not let an intruder back in."""
from __future__ import annotations

import json
import time

KINDS = ("account", "address", "machine")


class Containment:
    def __init__(self, company) -> None:
        """Load persisted containment entries and reapply their network blocks."""
        self.company = company
        self.file = company.state / "containment.json"
        saved = json.loads(self.file.read_text("utf-8")) if self.file.exists() else {}
        self.held: dict[str, dict] = saved.get("held", {})          # "account:jdoe" -> since, incident
        self.past: list[str] = saved.get("past", [])                # everybody who was in an attack before
        self._block()

    def __contains__(self, key: str) -> bool:
        """Report whether a containment key is currently held."""
        return key in self.held

    def _ip(self, key: str) -> str | None:
        """Resolve a held workstation or network address to its IP."""
        kind, _, name = key.partition(":")
        if kind == "machine":
            host = self.company.hosts.get(name)
            return host.ip if host else None
        return name if kind == "address" else None

    def _block(self) -> None:
        """Refresh the firewall's blocked addresses from held entries."""
        self.company.fabric.blocked = {ip for key in self.held if (ip := self._ip(key))}

    def _keep(self) -> None:
        """Apply network blocks and save the current containment state."""
        self._block()
        self.file.write_text(json.dumps({"held": self.held, "past": self.past}, indent=1), "utf-8")

    def remember(self, keys) -> None:
        """Refresh the bounded history of recently contained keys."""
        self.past = [*[p for p in self.past if p not in keys], *keys][-2000:]
        self._keep()

    def _allowed(self, key: str) -> bool:
        """Only people and the places they sit at. A server or a service account going dark would stop the company."""
        kind, _, name = key.partition(":")
        if kind == "account":
            user = self.company.directory.users.get(name)
            return bool(user) and user.kind != "service"
        if kind == "machine":
            return name in self.company.hosts and bool(self.company.hosts[name].owner)
        try:
            return kind == "address" and self.company.fabric.zone(name) == "internet"
        except ValueError:
            return False

    def cut(self, keys: list[str], incident: int | None = None) -> list[str]:
        """Returns the ones that are cut off now."""
        fresh = [k for k in dict.fromkeys(keys) if k not in self.held and self._allowed(k)]
        for key in fresh:
            kind, _, name = key.partition(":")
            entry = {"since": time.time(), "incident": incident}
            if kind == "account":
                entry["was_disabled"] = self.company.directory.users[name].disabled
            self.held[key] = entry
        if fresh:
            self.remember(fresh)                                            # block first, then end what is open
            blocked = {ip for k in fresh if (ip := self._ip(k))}
            self.company.fabric.drop(lambda c: c.src in blocked)
            for key in fresh:
                if key.startswith("account:"):
                    self.company.directory.set_disabled(key[8:], True)
        return [k for k in keys if k in self.held]

    def restore(self, keys: list[str] | None = None) -> list[str]:
        """Without `keys`, everybody."""
        back = [k for k in (list(self.held) if keys is None else dict.fromkeys(keys)) if k in self.held]
        for key in back:
            entry = self.held.pop(key)
            if key.startswith("account:") and not entry.get("was_disabled") and key[8:] in self.company.directory.users:
                self.company.directory.set_disabled(key[8:], False)
        if back:
            self._keep()
        return back
