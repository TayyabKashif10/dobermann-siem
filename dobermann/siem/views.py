"""What the dashboard shows, worked out from the two databases: the live log, the activity
chart, the resources an incident touches and why it has its severity."""
from __future__ import annotations

import json
import time
from collections import Counter

from ..collector.store import Store
from .cases import STAGE
from .incidents import Incidents, clock
from .knowledge import Knowledge

ACTIVE = ("open", "investigating")
REACH = 200_000                             # log lines one search looks back through; "older" carries on from there
CATEGORIES = ("severe", "suspicious", "unusual", "normal")
RANGES = {"1h": (3600, 60, 2), "6h": (6 * 3600, 360, 15), "24h": (24 * 3600, 1200, 60)}     # length, column width, seconds to keep the answer
NOTABLE = .25


def importance(value: float) -> str:
    return "critical" if value >= .9 else "high" if value >= .65 else "medium" if value >= .4 else "low"


class Views:
    def __init__(self, incidents: Incidents) -> None:
        self.incidents = incidents
        self._links: tuple = (None, {}, {})
        self._charts: dict[str, tuple[float, dict]] = {}

    # -- the live log -----------------------------------------------------------------------------
    def links(self) -> dict[int, tuple[int, int]]:
        """Log line -> the incident it belongs to and that incident's priority."""
        stamp = tuple(self.incidents.db.execute("SELECT count(*), max(updated_at) FROM incidents").fetchone())
        if stamp != self._links[0]:
            found, kinds = {}, {}
            for i in sorted(self.incidents.list(limit=1000), key=lambda i: (i["status"] not in ACTIVE, i["priority"]), reverse=True):
                found.update(dict.fromkeys(i["events"], (i["id"], i["priority"])))
                kinds.update(dict.fromkeys(i["events"], "normal" if i["status"] == "false-positive" else "severe" if i["priority"] <= 2 else "suspicious"))
            self._links = (stamp, found, kinds)
        return self._links[1]

    def marks(self) -> dict[int, tuple[str, str]]:
        """Log line -> category and reason, for every line that is not simply normal.
        Severe: evidence in a critical or high incident. Suspicious: in a medium or low one.
        Unusual: a sensor noticed it, but it was not enough for an incident."""
        self.links()
        kinds, why = self._links[2], dict(self.incidents.db.execute("SELECT event, title FROM noted").fetchall())
        found = {e: ("unusual", title) for e, title in why.items() if e not in kinds}
        found.update({e: (kind, why.get(e, "")) for e, kind in kinds.items() if kind != "normal"})
        return found

    def log(self, store: Store | None, *, after: int | None = None, before: int | None = None, shown: int = 0, limit: int = 200,
            text: str = "", place: str = "", user: str = "", type: str = "", outcome: str = "", category: str = "") -> dict:
        """Newest first by order of arrival. `after` follows the log without gaps, `before` goes
        further back, and `shown` is the oldest line on screen, whose links may have changed."""
        newest = (store.db.execute("SELECT max(id) FROM events").fetchone()[0] or 0) if store else 0
        analysed, marks = min(int(self.incidents.meta("cursor") or 0), newest), self.marks()
        if category:
            newest = analysed                                   # nobody knows yet what the rest is
        reset = after is not None and (newest - after > 5000 or after > newest)        # far behind, or a new store
        if reset:
            after = None
        top = before - 1 if before is not None else newest
        floor = after if after is not None else max(top - REACH, 0)
        if category in CATEGORIES[:3] and after is None:
            floor = 0                                           # few, and looked up directly
        where, values = ["id > ?", "id <= ?"], [floor, top]
        if category:
            where.append(f"id {'NOT ' if category == 'normal' else ''}IN (SELECT value FROM json_each(?))")
            values.append(json.dumps([e for e, (kind, _) in marks.items() if floor < e <= top and category in (kind, "normal")]))
        for given, clause in ((text.lower(), "instr(lower(raw), ?) > 0"), (user.lower(), "user = ?"), (type, "event_type GLOB ?"),
                              (place.lower(), "? IN (host, src_host, dest_host, src_ip, dest_ip, assigned_ip)")):
            if given:
                where.append(clause)
                values.append(given)
        if outcome == "refused":
            where.append("outcome IN ('failure', 'denied')")
        elif outcome == "worked":
            where.append("outcome IN ('success', 'allowed')")
        order = "ASC" if after is not None else "DESC"
        rows = [{**dict(r), "details": json.loads(r["details"])} for r in
                store.db.execute(f"SELECT * FROM events WHERE {' AND '.join(where)} ORDER BY id {order} LIMIT ?", (*values, limit))] if store else []
        full = len(rows) == limit
        if after is not None:
            newest = rows[-1]["id"] if full else newest
            rows.reverse()
        lowest = rows[-1]["id"] if full and after is None else floor + 1
        oldest = (store.db.execute("SELECT min(id) FROM events").fetchone()[0] or 0) if store else 0
        links, since = self.links(), min(shown or lowest, lowest)
        counts = Counter(kind for e, (kind, _) in marks.items() if oldest <= e <= analysed)
        counts["normal"] = max(analysed - oldest + 1, 0) - sum(counts.values()) if oldest else 0
        return {"events": rows, "newest": newest, "reset": reset, "searched_to": lowest, "more": 0 < oldest < lowest,
                "links": {str(e): link for e, link in links.items() if since <= e <= newest},
                "marks": {str(e): mark for e, mark in marks.items() if since <= e <= newest}, "analysed": analysed, "counts": {c: counts[c] for c in CATEGORIES}}

    # -- activity over time ---------------------------------------------------------------------------
    def chart(self, store: Store | None, span: str) -> dict:
        length, width, keep = RANGES[span]
        kept = self._charts.get(span)
        if kept and time.monotonic() - kept[0] < keep:
            return kept[1]
        end = int(time.time()) // width * width + width
        start, every, refused = end - length, Counter(), Counter()
        if store:
            bounds = clock(start), clock(end)
            for where, into in (("", every), (" AND outcome IN ('failure', 'denied')", refused)):
                for minute, count in store.db.execute(f"SELECT CAST(strftime('%s', substr(timestamp, 1, 16)) AS INTEGER), count(*) FROM events WHERE timestamp >= ? AND timestamp < ?{where} GROUP BY substr(timestamp, 1, 16)", bounds):
                    into[(minute - start) // width] += count
        answer = {"from": clock(start), "width": width, "events": [every[n] for n in range(length // width)], "refused": [refused[n] for n in range(length // width)]}
        self._charts[span] = (time.monotonic(), answer)
        return answer

    # -- what is affected --------------------------------------------------------------------------------
    @staticmethod
    def host(name: str, know: Knowledge | None) -> dict:
        ip = know.inventory.ip_of.get(name) if know else None
        return {"name": name, "ip": ip, "zone": know.inventory.zone(ip) if ip else None, "role": (know.owner.get(name) and f"Workstation of {know.owner[name]}" or know.role.get(name)) if ip else None,
                "importance": importance(know.criticality(name)) if ip else None}

    def affected(self, incident: dict, know: Knowledge | None) -> dict:
        """Machines, accounts and places of origin, each with what happened there."""
        machines: dict[str, list[dict]] = {}
        for step in incident["story"]:
            if step["host"]:
                machines.setdefault(step["host"], []).append(step)
        hosts = []
        for name, steps in machines.items():
            worst = max(steps, key=lambda s: (s["success"], s["weight"]))
            hosts.append({**self.host(name, know), "steps": len(steps), "succeeded": sum(s["success"] for s in steps), "first": min(s["time"] for s in steps), "last": max(s["until"] for s in steps), "what": worst["title"]})
        rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, None: 4}
        hosts.sort(key=lambda h: (not h["succeeded"], rank[h["importance"]], h["name"]))
        accounts = [{"name": u, "kind": know.kind(u) if know else None, "dept": know.dept(u) or None if know else None, "desk": know.desk.get(u) if know else None} for u in incident["users"]]
        origins = []
        for name in incident["sources"]:
            if know and name in know.inventory.ip_of:
                origins.append(self.host(name, know))
            else:
                origins.append({"name": name, "ip": name, "zone": know.inventory.zone(name) if know else None, "role": None, "importance": None})
        return {"hosts": hosts, "accounts": accounts, "origins": origins}

    @staticmethod
    def severity(incident: dict, know: Knowledge | None) -> list[str]:
        """The facts the priority rests on, in words. See `priority` in incidents.py."""
        notable = [s for s in incident["story"] if s["weight"] >= NOTABLE] or incident["story"]
        done, said = [s for s in notable if s["success"]], []
        if not done:
            said.append("Every notable step was refused, so nothing is known to be lost.")
        else:
            said.append(f"{len(done)} of {len(notable)} notable steps succeeded." if len(notable) > 1 else "The notable step succeeded.")
            hosts = {s["host"] for s in done if s["host"]}
            if know and hosts:
                top = max(sorted(hosts), key=know.criticality)
                role = know.role.get(top)
                said.append(f"It reached {top}{f' ({role})' if role else ''}, a machine of {importance(know.criticality(top))} importance.")
            if max(s["value"] for s in done) >= .55:
                said.append("It touched something sensitive.")
            furthest = max(done, key=lambda s: STAGE[s["tactic"]])
            if STAGE[furthest["tactic"]]:
                said.append(f"The furthest stage reached is {furthest['tactic'].replace('-', ' ')}, step {STAGE[furthest['tactic']]} of 6 in a typical attack.")
        said.append(f"The risk score is {int(incident['risk'] * 100)} out of 100. It says how far this is from normal work; an incident is raised from 50.")
        return said

    def exposed(self, active: list[dict], know: Knowledge | None) -> dict:
        """Machines and accounts across all open incidents, the most urgent first."""
        def ranked(pairs) -> list[dict]:
            seen: dict[str, dict] = {}
            for name, i in pairs:
                row = seen.setdefault(name, {"name": name, "priority": 4, "incidents": []})
                row["priority"] = min(row["priority"], i["priority"])
                row["incidents"].append(i["id"])
            return sorted(seen.values(), key=lambda r: (r["priority"], -len(r["incidents"]), r["name"]))
        hosts = ranked((h, i) for i in active for h in i["hosts"])
        accounts = ranked((u, i) for i in active for u in i["users"])
        return {"hosts": [{**h, **{k: v for k, v in self.host(h["name"], know).items() if k in ("role", "importance")}} for h in hosts[:8]], "host_count": len(hosts),
                "accounts": [{**a, "kind": know.kind(a["name"]) if know else None, "dept": know.dept(a["name"]) or None if know else None} for a in accounts[:8]], "account_count": len(accounts)}
