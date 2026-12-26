"""Who is really behind an event. Each host logs only the last hop; this follows the
trail back: a VPN pool address to the person and their internet address, a login that
came from the jump host to whoever typed `ssh` there, a query sent by a web server to
the visitor whose request caused it, and `root` to the account that used sudo."""
from __future__ import annotations

import re
from collections import defaultdict, deque
from dataclasses import dataclass

from .knowledge import Knowledge

HOPS = re.compile(r"\b(ssh|psql|redis-cli|curl|wget|nc|telnet|nslookup|dig|host|smbclient|ldapsearch)\b")
FRONTS = {"web01", "api01", "erp01", "intra01", "mail01", "vpn01", "rdgw01"}
PEOPLE = ("employee", "admin", "contractor", "customer", "unknown")


@dataclass(frozen=True)
class Actor:
    keys: tuple[str, ...]          # what links this to other activity, most telling first
    name: str                      # for people to read
    user: str | None
    kind: str                      # the account's kind
    zone: str                      # internet, vpn, workstations, servers, operator, …
    via: str = ""                  # the machine it passed through


class Actors:
    def __init__(self, know: Knowledge) -> None:
        """Initialize the attribution maps used to connect related events."""
        self.know = know
        self.leases: dict[str, tuple[float, str, str]] = {}                      # pool address -> since, user, internet address
        self.shells: dict[str, deque] = defaultdict(lambda: deque(maxlen=60))    # host -> time, user, source address, keys
        self.typed: dict[str, deque] = defaultdict(lambda: deque(maxlen=60))     # host -> time, command, keys, name
        self.seats: dict[str, tuple[float, tuple[str, ...]]] = {}                # person -> time, the address they last logged in from
        self.visits: dict[str, deque] = defaultdict(lambda: deque(maxlen=200))   # web server -> time, keys, name

    def _address(self, ip: str, zone: str | None, host: str | None) -> tuple[tuple[str, ...], str]:
        """Build correlation keys for a source address, zone, and known host."""
        if zone == "vpn":
            if lease := self.leases.get(ip):
                return (f"ip:{lease[2]}", f"user:{lease[1]}"), f"{lease[1]} over VPN from {lease[2]}"
            return (f"ip:{ip}",), f"VPN address {ip}"
        if zone == "workstations" and host:
            return (f"host:{host}",), host
        return ((f"srv:{host}",), host) if host else ((f"ip:{ip}",), ip)

    def of(self, event: dict, t: float) -> Actor:
        """Resolve an event to the most specific actor supported by its source and session data."""
        know, kind_of = self.know, self.know.kind
        user = event.get("user")
        ip = event.get("src_ip") or event.get("assigned_ip")
        zone = event.get("src_zone") or ""
        host = event.get("src_host")
        kind, keys, name, via = kind_of(user), (), "", ""
        person = kind in PEOPLE and event["outcome"] != "failure" and event["event_type"] != "auth.mfa.required"
        if event.get("assigned_ip") and not zone:
            zone = "vpn"
        if ip in ("-", "?"):
            ip = None

        # Resolve the observed source through the network and recent sessions.
        if zone == "operator" and person:                       # this PC itself: many people's tools can share it
            keys, name = (f"user:{user}",), user
        elif ip and host not in know.servers:
            keys, name = self._address(ip, zone, host)
        elif host in know.servers:
            keys, name, via = *self._behind(event, host, user, kind, t), host
            zone = "servers"
        elif kind == "system" or not user:
            for since, who, src, linked in reversed(self.shells[event["host"]]):
                if t - since < 900:
                    keys, name = linked, who or src
                    break
        # Recover the original account for a system action from a matching session.
        if kind == "system" and ip:
            for since, who, src, linked in reversed(self.shells[event["host"]]):
                if src == ip and kind_of(who) in PEOPLE and t - since < 3600:
                    keys, name = tuple(dict.fromkeys(keys + linked)), who
                    break
        # Account-only records can still be tied to a recent workstation or session.
        if person and not ip and not keys and user in self.seats and t - self.seats[user][0] < 3600:
            keys = self.seats[user][1]                              # applications log the name only; the login said where from
        if person:
            keys = tuple(dict.fromkeys(keys + (f"user:{user}",)))
            if not name or (zone == "workstations" and know.at_own_desk(user, host)):
                name = user
            elif user not in name:
                name = f"{user} at {name}"
        elif kind == "service" and not (via in FRONTS):
            name = f"{user} at {name}" if name else user
        return Actor(keys or (f"srv:{event['host']}",), name or event["host"], user, kind, zone, via)

    def _behind(self, event: dict, host: str, user: str | None, kind: str, t: float) -> tuple[tuple[str, ...], str]:
        """Someone reached this from one of our own servers. Who was working through it?"""
        for since, command, keys, name in reversed(self.typed[host]):
            if -2 <= t - since <= 20:
                target = event.get("dest_host") or event["host"]
                if target in command or HOPS.search(command):
                    return keys, name
        if host in FRONTS and kind not in PEOPLE:
            for since, keys, name in reversed(self.visits[host]):
                if -1 <= t - since <= 4:
                    return keys, f"{name} through {host}"
        if kind in PEOPLE and user:
            return (f"user:{user}",), user
        for since, who, src, keys in reversed(self.shells[host]):
            if t - since < 600 and kind_of_person(self.know, who):
                return keys, f"{who} on {host}"
        return (f"srv:{host}",), host

    def note(self, event: dict, actor: Actor, t: float) -> None:
        """Remember what later events need for their own trail."""
        kind = event["event_type"]
        if kind == "auth.login.success" and actor.kind in PEOPLE and event.get("src_ip") and event.get("src_host") not in self.know.servers:
            self.seats[event["user"]] = (t, tuple(k for k in actor.keys if not k.startswith("user:")))
        if kind == "vpn.session.start":
            self.leases[event["assigned_ip"]] = (t, event["user"], event["src_ip"])
        elif kind == "auth.login.success" and event.get("dest_service") in ("ssh", "telnet", "rdp"):
            self.shells[event.get("dest_host") or event["host"]].append((t, event["user"], event["src_ip"], actor.keys))
        elif kind == "process.start":
            command = event["details"].get("command") or ""
            if HOPS.search(command):
                self.typed[event["host"]].append((t, command, actor.keys, actor.name))
            if actor.kind in PEOPLE or actor.user == "www-data":
                self.shells[event["host"]].append((t, event["user"], event["src_ip"], actor.keys))
        elif kind == "network.connection.allowed" and event.get("dest_host") in FRONTS and event.get("src_host") not in self.know.servers:
            self.visits[event["dest_host"]].append((t, actor.keys, actor.name))
        elif kind == "web.request" and event["host"] in FRONTS and event.get("src_host") not in self.know.servers:
            self.visits[event["host"]].append((t, actor.keys, actor.name))


def kind_of_person(know: Knowledge, user: str | None) -> bool:
    """Report whether an account belongs to a person in the company."""
    return know.kind(user) in PEOPLE
