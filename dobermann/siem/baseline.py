"""What is normal here. Counts who does what, by person and by group of colleagues, and
says how surprising something is in bits: 0 is routine, 10 is one in a thousand.

Groups with little history give little surprise, so a young baseline stays quiet
instead of calling everything new."""
from __future__ import annotations

import json
import math
from collections import defaultdict

from .knowledge import Knowledge
from .language import program, sql_shape, web_shape

MOST = 12.0


class Baseline:
    def __init__(self) -> None:
        """Initialize per-group counters and numeric running statistics."""
        self.counts: dict[str, dict[str, float]] = defaultdict(lambda: defaultdict(float))
        self.totals: dict[str, float] = defaultdict(float)
        self.numbers: dict[str, list[float]] = {}               # count, mean and spread of log values

    def learn(self, group: str, value: str, times: float = 1) -> None:
        """Record a weighted observation of a value in its group."""
        self.counts[group][value] += times
        self.totals[group] += times

    def measure(self, name: str, value: float) -> None:
        """Update the count, mean, and variance accumulator for a log-scaled observation."""
        # Update the mean and variance online so individual samples need no storage.
        n, mean, spread = self.numbers.get(name, [0, 0.0, 0.0])
        x = math.log1p(max(value, 0))
        n += 1
        change = x - mean
        mean += change / n
        self.numbers[name] = [n, mean, spread + change * (x - mean)]

    def bits(self, group: str, value: str) -> float:
        """Estimate how surprising a value is given its group's observed frequency."""
        total = self.totals.get(group, 0)
        if not total:
            return 0.0
        # Smooth the observed frequency, then reduce confidence for small samples.
        held = self.counts[group]
        share = (held.get(value, 0) + 0.3) / (total + 0.3 * (len(held) + 1))
        return min(-math.log2(share), MOST) * total / (total + 25)

    def seen(self, group: str, value: str) -> float:
        """Return the stored frequency, defaulting to zero for unseen values."""
        return self.counts[group].get(value, 0) if group in self.counts else 0

    def novelty(self, group: str, value: str) -> float:
        """0 to 1: how sure we are that this is out of the ordinary."""
        return min(max((self.bits(group, value) - 4.5) / 4.5, 0), 1)

    def deviation(self, name: str, value: float) -> float:
        """Standard deviations above the usual, on a log scale."""
        n, mean, spread = self.numbers.get(name, [0, 0, 0])
        return 0.0 if n < 15 else (math.log1p(max(value, 0)) - mean) / max(math.sqrt(spread / n), 0.25)

    # -- keeping it ------------------------------------------------------------------
    def dump(self) -> dict:
        """Serialize counters and numeric summaries for persistence."""
        return {"counts": {g: {v: round(c, 2) for v, c in held.items()} for g, held in self.counts.items()}, "numbers": self.numbers}

    @classmethod
    def load(cls, data: dict) -> "Baseline":
        """Rebuild a baseline and its group totals from persisted data."""
        self = cls()
        # Reconstruct totals from the stored frequencies instead of persisting both.
        for group, held in data["counts"].items():
            for value, times in held.items():
                self.learn(group, value, times)
        self.numbers = {k: list(v) for k, v in data["numbers"].items()}
        return self

    def copy(self) -> "Baseline":
        """Return an independent baseline through the persisted representation."""
        return Baseline.load(json.loads(json.dumps(self.dump())))


def origin_class(know: Knowledge, event: dict) -> str:
    """Where from, in terms that hold for a whole group: 'own desk', 'vpn', 'jump01', …"""
    zone, host = event.get("src_zone"), event.get("src_host")
    if zone == "workstations" and host:
        return "own desk" if know.at_own_desk(event.get("user"), host) else "desk"
    return host or zone or "-"


def refusal(event: dict) -> tuple[str, str]:
    """What was refused, without the parts that change every time."""
    details = event["details"]
    resource = str(details.get("resource") or details.get("path") or event.get("reason") or "").split("/")[0]
    if ":" in resource:
        resource = resource.split(":")[0]
    return f"{event['host']} {details.get('action') or ''}", "#" if resource.isdigit() else resource[:60]


def habits(know: Knowledge, event: dict) -> list[tuple[str, str]]:
    """The facts about one event worth counting, as (group, value)."""
    kind, user, details = event["event_type"], event.get("user"), event["details"]
    peers, found = know.peers(user), []
    if kind == "auth.login.success" and event["is_primary"]:
        found = [(f"login:{peers}", f"{origin_class(know, event)}>{event.get('dest_service')}")]
        if know.kind(user) in ("employee", "admin", "contractor", "service"):
            found.append((f"from:{user}", origin_class(know, event)))
    elif kind.startswith("network.connection."):
        source = event.get("src_host") if event.get("src_host") in know.servers else event.get("src_zone") or "-"
        target = event.get("dest_host") or "-"
        target = target if target in know.servers else "workstation"
        found = [(f"{'flow' if kind.endswith('allowed') else 'drop'}:{source}", f"{target}:{event.get('dest_port')}")]
    elif kind == "access.denied":
        place, what = refusal(event)
        found = [(f"refused:{peers}", f"{place}|{what}")]
    elif kind == "db.query":
        found = [(f"sql:{peers}@{origin_class(know, event)}", sql_shape(details.get("statement", "")))]
    elif kind == "cache.command":
        found = [(f"cache:{event.get('src_host') or event.get('src_zone')}", details.get("command", ""))]
    elif kind == "process.start":
        found = [(f"run:{know.kind(user)}", program(details.get("command", "")))]
    elif kind == "web.request":
        found = [(f"web:{event['host']}", f"{details['method']} {web_shape(details['url'])[0]} {details['status'] // 100}")]
    elif kind.startswith("file.") and event.get("dest_service") in ("smb", "ftp"):
        found = [(f"files:{peers}", f"{kind}:{str(details.get('path', '')).lstrip('/').split('/')[0]}")]
    elif kind.startswith(("app.", "account.", "mail.", "privilege.", "service.", "task.", "config.", "print.", "directory.")):
        found = [(f"act:{peers}", kind)]
        if kind == "app.record_updated" and not str(details.get("value", "")).isdigit():
            found.append((f"value:{details.get('module')}", str(details.get("value"))))
    return found
