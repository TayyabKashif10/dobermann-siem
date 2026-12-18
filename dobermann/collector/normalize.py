"""Turns one native log line into one event: common fields, UTC time, host names."""
from __future__ import annotations

import datetime as dt
import ipaddress
import json
from pathlib import Path

import yaml

from ..company.core.settings import OPERATOR_IP, PACKAGE
from .parsers import Unparsed, parse, source_of

UTC = dt.timezone.utc


def iso(when: dt.datetime) -> str:
    """One fixed UTC format, so that text order is time order."""
    return when.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.") + f"{when.microsecond // 1000:03d}Z"


class Inventory:
    """What the SIEM knows about the network: names, addresses, zones and services."""

    def __init__(self, book: dict, plan: dict) -> None:
        """Build lookups for hosts, zones, and services from the company inventory."""
        self.domain: str = book["domain"].lower()
        self.ip_of = {name: h["ip"] for name, h in book["hosts"].items()}
        self.name_of = {ip: name for name, ip in self.ip_of.items()}
        self.zones = {}
        for name, zone in plan["zones"].items():
            prefix = book["internet"] if name == "internet" else book["prefix"]
            self.zones[name] = ipaddress.ip_network(f"{prefix}.{zone['net']}")

        # Treat single ports and configured port lists the same way at lookup time.
        self.ports: dict[str, dict[str, list[int]]] = {}         # host -> service -> ports
        for name in self.ip_of:
            services = plan["hosts"].get(name, plan["workstations"])["services"]
            self.ports[name] = {s: p if isinstance(p, list) else [p] for s, p in services.items()}

    @classmethod
    def load(cls, state: Path) -> "Inventory":
        """Load the address book from disk and pair it with the company plan."""
        book = json.loads((state / "hosts.json").read_text("utf-8"))
        plan = yaml.safe_load((PACKAGE / "company.yaml").read_text("utf-8"))
        return cls(book, plan)

    def zone(self, ip: str) -> str | None:
        """Return the zone for an address, or None for an invalid or unknown address."""
        if ip == OPERATOR_IP:
            return "operator"
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            return None
        return next((name for name, net in self.zones.items() if address in net), None)

    def host(self, name: str) -> str | None:
        """A host name from a short name, full name or address."""
        name = name.lower().rstrip(".").removesuffix("." + self.domain)
        return name if name in self.ip_of else self.name_of.get(name)

    def service(self, host: str, port: int) -> str | None:
        """Identify the service listening on a host's port."""
        services = self.ports.get(host, {})
        if 30000 <= port < 30010 and "ftp" in services:
            return "ftp-data"
        return next((service for service, ports in services.items() if port in ports), None)

    def user(self, name: str | None) -> str | None:
        """'BRACKENFIELD\\JDoe', 'JDOE' and 'jdoe@brackenfield.local' are all 'jdoe'."""
        name = (name or "").strip().lower().rsplit("\\", 1)[-1].removesuffix("@" + self.domain)
        return name if name not in ("", "-") else None


def to_utc(when, now: dt.datetime, zone: dt.tzinfo | None = None) -> dt.datetime:
    """`when` is epoch seconds, a datetime, or a (month, day, time) without a year.
    Times without a zone are in the hosts' local zone, which is this PC's."""
    if isinstance(when, (int, float)):
        return dt.datetime.fromtimestamp(when, UTC)
    if isinstance(when, tuple):
        month, day, clock = when
        local = now.astimezone(zone)
        # The latest year that does not put the line in the future (a day of slack for clocks).
        for year in range(local.year + 1, local.year - 9, -1):
            try:
                moment = dt.datetime.combine(dt.date(year, month, day), clock)
            except ValueError:                                  # 29 February
                continue
            moment = moment.replace(tzinfo=zone) if zone else moment.astimezone()
            if moment <= now + dt.timedelta(days=1):
                return moment.astimezone(UTC)
        raise ValueError("no year fits")
    if when.tzinfo is None:
        when = when.replace(tzinfo=zone) if zone else when.astimezone()
    return when.astimezone(UTC)


def normalize(host: str, path: str, line: str, inventory: Inventory, now: dt.datetime, zone: dt.tzinfo | None = None) -> dict:
    """Always returns an event. A line that nobody understands becomes 'unparsed'."""
    # Preserve the raw line and any timestamp the parser recovered.
    try:
        found = parse(path, line)
    except Unparsed as problem:
        found = {"event_type": "unparsed", "when": problem.when}
    details = {k: v for k, v in found.pop("details", {}).items() if v is not None}
    moment = _event_time(found.pop("when", None), now, zone)
    if moment is None:
        moment = now
        details["time_source"] = "collected"

    # Parser fields can override defaults. All events retain their log provenance.
    event = {
        "timestamp": iso(moment),
        "collected_at": iso(now),
        "host": host,
        "source": source_of(path),
        "log_path": path,
        "raw": line,
        "outcome": None,
        "reason": None,
        "is_primary": 1,
        **found,
        "details": details,
    }
    _account_fields(event, inventory)
    _network_fields(event, inventory)
    return event


def _event_time(when, now: dt.datetime, zone: dt.tzinfo | None) -> dt.datetime | None:
    """Resolve a parsed timestamp, leaving unusable times for the caller to mark."""
    try:
        return to_utc(when, now, zone) if when is not None else None
    except (ValueError, OverflowError, OSError):
        return None


def _account_fields(event: dict, inventory: Inventory) -> None:
    """Canonicalize the acting account and the account an action targeted."""
    details = event["details"]
    named = event.get("user")
    event["user"] = inventory.user(named)
    if named and event["user"] and named.strip().lower() != event["user"]:
        details["user_as_written"] = named
    if "subject" in details:                                    # the account acted upon
        details["subject"] = inventory.user(details["subject"])


def _network_fields(event: dict, inventory: Inventory) -> None:
    """Fill source and destination fields using the network inventory."""
    for key in ("src_ip", "assigned_ip", "reason"):
        if event.get(key) in ("-", ""):
            event[key] = None

    if event.get("src_ip"):
        event["src_host"] = inventory.name_of.get(event["src_ip"])
        event["src_zone"] = inventory.zone(event["src_ip"])
    # Prefer the logged destination. Otherwise a remote request targets this host.
    target = event.pop("dest", None) or event.get("dest_ip") or (event["host"] if event.get("src_ip") else None)
    if target:
        event["dest_host"] = inventory.host(target)
        event["dest_ip"] = inventory.ip_of.get(event["dest_host"], event.get("dest_ip"))
        if event["dest_host"] is None:
            event["details"].setdefault("dest", target)
    # Infer the missing side of a service and port pair only when it is known.
    name, port, service = event.get("dest_host"), event.get("dest_port"), event.get("dest_service")
    if name and port and not service:
        event["dest_service"] = inventory.service(name, port)
    elif name and service and not port:
        ports = inventory.ports[name].get(service, [])
        event["dest_port"] = ports[0] if len(ports) == 1 else None          # 80 or 443: the log does not say
