"""What people get to see: an incident with a priority, a plain title, the story in order,
why it was raised, and what to do first. Kept in its own database beside the events."""
from __future__ import annotations

import json
import sqlite3
from collections import Counter
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from .cases import NOTABLE, STAGE, Case, features
from .knowledge import Knowledge

PRIORITIES = {1: "critical", 2: "high", 3: "medium", 4: "low"}
STATUSES = ("open", "investigating", "resolved", "false-positive")
SCHEMA = """
CREATE TABLE IF NOT EXISTS incidents(
    id INTEGER PRIMARY KEY AUTOINCREMENT, status TEXT NOT NULL DEFAULT 'open', priority INTEGER NOT NULL, risk REAL NOT NULL, category TEXT NOT NULL,
    title TEXT NOT NULL, who TEXT NOT NULL, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, opened_at TEXT NOT NULL, updated_at TEXT NOT NULL,
    tactics TEXT NOT NULL, hosts TEXT NOT NULL, users TEXT NOT NULL, sources TEXT NOT NULL, story TEXT NOT NULL, reasons TEXT NOT NULL, advice TEXT NOT NULL,
    events TEXT NOT NULL, merged_into INTEGER, note TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS incidents_seen ON incidents(last_seen);
CREATE TABLE IF NOT EXISTS alerts(
    id INTEGER PRIMARY KEY AUTOINCREMENT, incident INTEGER NOT NULL, raised_at TEXT NOT NULL, event_time TEXT NOT NULL, priority INTEGER NOT NULL, risk REAL NOT NULL,
    what TEXT NOT NULL, title TEXT NOT NULL, events TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS changes(
    id INTEGER PRIMARY KEY AUTOINCREMENT, incident INTEGER NOT NULL, at TEXT NOT NULL, status TEXT NOT NULL, note TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS responses(
    id INTEGER PRIMARY KEY AUTOINCREMENT, incident INTEGER NOT NULL, target TEXT NOT NULL, state TEXT NOT NULL, asked_at TEXT NOT NULL, done_at TEXT);
CREATE INDEX IF NOT EXISTS responses_incident ON responses(incident);
CREATE TABLE IF NOT EXISTS noted(event INTEGER PRIMARY KEY, weight REAL NOT NULL, title TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);
"""
LISTS = ("tactics", "hosts", "users", "sources", "story", "reasons", "advice", "events")


def clock(t: float) -> str:
    """Format epoch seconds as an ISO UTC timestamp with millisecond precision."""
    moment = datetime.fromtimestamp(t, timezone.utc)
    return moment.strftime("%Y-%m-%dT%H:%M:%S.") + f"{moment.microsecond // 1000:03d}Z"


def category(case: Case) -> str:
    """One name for the whole pattern, from what weighs most in it."""
    weight = Counter()
    kinds = {}
    for held in case.held.values():
        s = held.signal
        if s.weight >= NOTABLE:
            weight[s.tactic] = max(weight[s.tactic], s.weight)
            kinds[s.kind] = max(kinds.get(s.kind, 0), s.weight)
    strong = {t for t, w in weight.items() if w >= .4}
    stages = {STAGE[t] for t in strong} - {0}
    if len(stages) >= 3 or len(stages) == 2 and max(stages) >= 5 and min(stages) <= 2 and len(strong) >= 3:
        return "Multi-stage intrusion"
    rules = [("Ransomware or file destruction", ("odd-ending", "read-then-replaced", "ransom-note", "bulk-delete", "bulk-write")), ("Log tampering", ("log-altered", "cmd-log-tampering", "cmd-event-log-clear")),
             ("Decoy touched", ("decoy-opened",)), ("Payment fraud", ("own-approval", "large-payment", "many-payments")), ("Web shell or command injection", ("web-server-shell", "command-injection", "script-upload", "script-in-uploads")),
             ("Web attack", ("web-sqli", "web-traversal", "web-script", "web-template", "web-wrapper", "web-injection", "sql-sqli", "application-off-script", "hidden-pages", "attack-tool")),
             ("Account takeover", ("in-after-guessing", "in-after-spraying", "reset-and-enter", "wrong-desk", "unlisted-account", "admin-odd-route")),
             ("Password guessing", ("guessing", "slow-guessing", "spraying", "many-places", "distributed-guessing", "code-guessing", "code-pending", "lockouts")),
             ("Stolen service password", ("found-password-used", "service-account-misuse")), ("Firewall or network change", ("firewall-change", "port-shut", "built-in-account")),
             ("Data theft", ("bulk-read", "whole-tables", "walking-numbers", "personnel-records", "dns-tunnel", "secrets-table", "settings-read")), ("Unauthenticated access attempt", ("no-credentials",)),
             ("Mail abuse", ("forged-sender", "lookalike-sender", "mass-mail", "mail-refused")), ("Reconnaissance", ("port-scan", "directory-harvest", "name-sweep", "unknown-names", "looking-around", "many-doors", "blocked-connection")),
             ("Access outside role", ("refused", "many-refusals", "not-entitled", "sudo-refused"))]
    scores = [(max((kinds.get(k, 0) for k in names), default=0), -place, title) for place, (title, names) in enumerate(rules)]
    best = max(scores)
    return best[2] if best[0] >= .25 else {"persistence": "Persistence on a host", "impact": "Disruption", "credential-access": "Credential theft", "exfiltration": "Data theft"}.get(
        weight.most_common(1)[0][0] if weight else "", "Unusual behaviour")


def priority(case: Case, know: Knowledge) -> int:
    """How soon somebody should look: how far it got, what it can hurt, how sure we are."""
    notable = [h.signal for h in case.held.values() if h.signal.weight >= .25]
    done = [s for s in notable if s.success]
    reach = max((s.weight * max(s.value, know.criticality(s.host)) for s in done), default=0)
    stages = {STAGE[s.tactic] for s in done} - {0}
    spread = min(1.0, max(len(stages) - 1, 0) / 3 + .15 * (max(stages, default=0) >= 5) + .1 * (len({s.host for s in done}) >= 3))
    level = .4 * reach + .35 * spread + .25 * case.score
    if not done:
        return 3 if case.score > .85 and (len(notable) >= 3 or max((s.weight for s in notable), default=0) >= .8) else 4
    if max(s.floor for s in done) >= .75 or any(s.weight >= .9 and s.value >= .7 for s in done):
        level = max(level, .5)
    return 1 if level >= .72 else 2 if level >= .5 else 3 if level >= .36 else 4


def advice(case: Case, know: Knowledge) -> list[str]:
    """Choose response advice from the case's strongest findings and affected resources."""
    signals = [h.signal for h in case.held.values() if h.signal.weight >= .25]
    kinds, tips = {s.kind for s in signals}, []
    people = sorted({k[5:] for k in case.keys if k.startswith("user:")})
    outside = sorted(k[3:] for k in case.keys if k.startswith("ip:") and know.inventory.zone(k[3:]) == "internet")
    desks = sorted(k[5:] for k in case.keys if k.startswith("host:"))
    inside = any(s.success and s.tactic not in ("discovery", "policy-violation") for s in signals)
    if people and inside:
        tips.append(f"Contact {', '.join(people[:3])} by phone; if they do not recognise this, keep the account disabled.")
    if outside:
        tips.append(f"Keep {', '.join(outside[:3])} blocked at the firewall and look for other logins from there.")
    if desks and inside:
        tips.append(f"Keep {', '.join(desks[:3])} off the network until it has been examined.")
    accounts = sorted({s.actor.user for s in signals if s.actor.kind == "service" and s.actor.user})
    if accounts or kinds & {"found-password-used", "secret-document", "settings-read", "cmd-config-secrets"}:
        tips.append(f"Change the password of {', '.join(accounts) or 'every account named in the opened files'}, and take it out of shared documents.")
    if kinds & {"web-server-shell", "script-upload", "script-in-uploads", "command-injection"}:
        tips.append("Remove the uploaded script, check the web server's files, and replace the database password it holds.")
    if kinds & {"firewall-change", "port-shut", "device-configured"}:
        tips.append("Compare the firewall and switch configuration with the approved one and undo the change.")
    if kinds & {"log-altered", "cmd-log-tampering"}:
        tips.append("Trust the copies held here, not the host's own log. Treat the host as compromised.")
    if kinds & {"odd-ending", "read-then-replaced", "bulk-delete", "bulk-write"}:
        tips.append("Cut write access to the share now and check last night's backup before restoring.")
    if kinds & {"cmd-private-key", "cmd-backup-read", "backup-read"}:
        tips.append("Replace the backup key and find every login made with it.")
    if kinds & {"own-approval", "large-payment", "many-payments"}:
        tips.append("Hold the payments and confirm them with the supplier by phone.")
    return tips or ["Ask the person what they were doing. Close it as a false positive if it was their job, and the SIEM will learn from that."]


def culprits(case: Case, know: Knowledge) -> list[str]:
    """Whom to cut off: the accounts, workstations and internet addresses that did something
    notable. Not the accounts that were attacked, and not servers or service accounts."""
    found = []
    for held in sorted(case.held.values(), key=lambda h: -h.signal.weight):
        if held.signal.weight < NOTABLE:
            continue
        linked = held.signal.link if held.signal.kind == "reset-and-enter" else ()      # both the helper and the account they took
        for key in dict.fromkeys(held.signal.actor.keys + linked):
            kind, _, name = key.partition(":")
            if kind == "user" and know.kind(name) in ("employee", "admin", "contractor", "unknown"):
                found.append(f"account:{name}")
            elif kind == "host" and name in know.owner:
                found.append(f"machine:{name}")
            elif kind == "ip" and know.inventory.zone(name) == "internet":
                found.append(f"address:{name}")
    return list(dict.fromkeys(found))


def describe(case: Case, know: Knowledge, detector) -> dict:
    """Build the persisted incident summary, ordered story, and evidence IDs."""
    held = sorted(case.held.values(), key=lambda h: (h.first, -h.signal.weight))
    shown = [h for h in held if h.signal.weight >= .1] or held
    strongest = max(held, key=lambda h: h.signal.weight).signal
    reasons = []
    # Estimate a finding's contribution by scoring the case without it.
    for h in sorted(held, key=lambda h: -h.signal.weight)[:6]:
        key = (h.signal.kind, h.signal.mark)
        del case.held[key]
        try:
            without = detector.score(case) if case.held else 0.0
        finally:
            case.held[key] = h
        reasons.append({"title": h.signal.title, "adds": round(max(case.score - without, 0), 3), "weight": round(h.signal.weight, 2)})
    kind = category(case)
    return {"priority": priority(case, know), "risk": round(case.score, 4), "category": kind, "title": f"{kind}: {strongest.title}"[:220], "who": case.name,
            "first_seen": clock(case.first), "last_seen": clock(case.last),
            "tactics": list(dict.fromkeys(h.signal.tactic for h in shown)), "hosts": sorted({h.signal.host for h in shown if h.signal.host}),
            "users": sorted({h.signal.actor.user for h in shown if h.signal.actor.user} | {k[5:] for k in case.keys if k.startswith("user:")}),
            "sources": sorted(k.split(":", 1)[1] for k in case.keys if k.startswith(("ip:", "host:", "srv:"))),
            "story": [{"time": clock(h.first), "until": clock(h.last), "count": h.count, "kind": h.signal.kind, "tactic": h.signal.tactic, "technique": h.signal.technique, "title": h.signal.title,
                       "weight": round(h.signal.weight, 2), "host": h.signal.host, "who": h.signal.actor.name, "success": h.signal.success, "value": round(h.signal.value, 2), "events": h.events[-40:]} for h in shown],
            "reasons": reasons, "advice": advice(case, know), "events": sorted({e for h in held for e in h.events})}


class Incidents:
    def __init__(self, path: Path, read_only: bool = False) -> None:
        """Open the incident database and initialize its schema for writers."""
        self.path = Path(path)
        if read_only:
            self.db = sqlite3.connect(f"{self.path.resolve().as_uri()}?mode=ro", uri=True, isolation_level=None, timeout=30, check_same_thread=False)
        else:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.db = sqlite3.connect(self.path, isolation_level=None, timeout=30, check_same_thread=False)
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=NORMAL")
            self.db.executescript(SCHEMA)
        self.db.row_factory = sqlite3.Row

    def close(self) -> None:
        """Close this incident database connection."""
        self.db.close()

    @contextmanager
    def transaction(self):
        """Commit related incident writes together or roll them back on failure."""
        self.db.execute("BEGIN IMMEDIATE")
        try:
            yield
            self.db.execute("COMMIT")
        except BaseException:
            if self.db.in_transaction:
                self.db.execute("ROLLBACK")
            raise

    def meta(self, key: str, value: str | None = None) -> str | None:
        """Read a metadata entry, or replace it when a value is supplied."""
        if value is not None:
            self.db.execute("INSERT OR REPLACE INTO meta VALUES(?, ?)", (key, value))
            return value
        row = self.db.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return row["value"] if row else None

    def save(self, number: int | None, facts: dict, now: str) -> int:
        """Insert a new incident or update an existing one and return its ID."""
        values = {k: json.dumps(v) if k in LISTS else v for k, v in facts.items()}
        if number is None:
            values.update(opened_at=now, updated_at=now)
            cursor = self.db.execute(f"INSERT INTO incidents({', '.join(values)}) VALUES({', '.join('?' * len(values))})", tuple(values.values()))
            return cursor.lastrowid
        values["updated_at"] = now
        self.db.execute(f"UPDATE incidents SET {', '.join(f'{k} = ?' for k in values)} WHERE id = ?", (*values.values(), number))
        return number

    def alert(self, incident: int, facts: dict, what: str, title: str, events: list[int], when: float, now: str) -> None:
        """Record an incident alert with the most recent evidence IDs."""
        self.db.execute("INSERT INTO alerts(incident, raised_at, event_time, priority, risk, what, title, events) VALUES(?, ?, ?, ?, ?, ?, ?, ?)",
                        (incident, now, clock(when), facts["priority"], facts["risk"], what, title, json.dumps(events[-60:])))

    def note(self, seen: dict[int, tuple[float, str]]) -> None:
        """Log lines that stood out, incident or not, each with the strongest reason."""
        self.db.executemany("INSERT INTO noted VALUES(?, ?, ?) ON CONFLICT(event) DO UPDATE SET weight = excluded.weight, title = excluded.title WHERE excluded.weight > weight",
                            [(event, weight, title) for event, (weight, title) in seen.items()])

    def merge(self, gone: int, into: int, now: str) -> None:
        """Resolve a duplicate incident and move its alerts and responses."""
        self.db.execute("UPDATE incidents SET merged_into = ?, status = 'resolved', updated_at = ?, note = note || ? WHERE id = ?", (into, now, f"Merged into incident {into}. ", gone))
        self.db.execute("UPDATE alerts SET incident = ? WHERE incident = ?", (into, gone))
        self.db.execute("UPDATE responses SET incident = ? WHERE incident = ?", (into, gone))

    # -- cutting off. A row is wanted (or noted, if only reported), then cut, then restoring, then restored.
    def cut_off(self, incident: int, targets: list[str], now: str, really: bool = True, again: bool = True) -> None:
        """Ask for whoever is not cut off for this incident yet. Someone who was let back in only goes out `again` for something new that worked."""
        done = "'wanted', 'cut', 'noted', 'reported'" + ("" if again else ", 'restoring', 'restored'")
        held = {r["target"] for r in self.db.execute(f"SELECT target FROM responses WHERE incident = ? AND state IN ({done})", (incident,))}
        self.db.executemany("INSERT INTO responses(incident, target, state, asked_at) VALUES(?, ?, ?, ?)", [(incident, t, "wanted" if really else "noted", now) for t in targets if t not in held])

    def restore(self, incident: int, shared: bool = True) -> None:
        """Let everybody of this incident back in. Without `shared`, except those another open incident also wants out."""
        more = "" if shared else """ AND target NOT IN (SELECT r.target FROM responses r JOIN incidents i ON i.id = r.incident
                                WHERE r.incident != responses.incident AND r.state IN ('wanted', 'cut') AND i.status IN ('open', 'investigating'))"""
        self.db.execute(f"UPDATE responses SET state = 'restoring' WHERE incident = ? AND state IN ('wanted', 'cut'){more}", (incident,))

    def orders(self) -> list[dict]:
        """What the company has not been told yet, one order per incident and kind."""
        found: dict[tuple, dict] = {}
        for r in self.db.execute("SELECT r.*, i.priority, i.title FROM responses r LEFT JOIN incidents i ON i.id = r.incident WHERE r.state IN ('wanted', 'noted', 'restoring') ORDER BY r.id"):
            do = {"wanted": "cut", "noted": "report", "restoring": "restore"}[r["state"]]
            order = found.setdefault((r["incident"], do), {"do": do, "incident": r["incident"], "priority": r["priority"], "title": r["title"], "keys": [], "rows": []})
            order["keys"].append(r["target"])
            order["rows"].append(r["id"])
        return list(found.values())

    def confirmed(self, orders: list[dict], held: set[str]) -> None:
        """The company did as it was told, and `held` is who is cut off there now."""
        now = clock(datetime.now(timezone.utc).timestamp())
        for order in orders:
            action = order["do"]
            was = {"cut": "wanted", "report": "noted", "restore": "restoring"}[action]
            for row, key in zip(order["rows"], order["keys"]):
                if action == "cut":
                    state = "cut" if key in held else "refused"
                else:
                    state = "reported" if action == "report" else "restored"
                # A newer order may have changed the row while this one was sent.
                self.db.execute("UPDATE responses SET state = ?, done_at = ? WHERE id = ? AND state = ?", (state, now, row, was))
        # Reconcile previously confirmed restrictions against the company's reply.
        for r in self.db.execute("SELECT id, target FROM responses WHERE state = 'cut'").fetchall():
            if r["target"] not in held:                          # let back in on the company's side
                self.db.execute("UPDATE responses SET state = 'restored', done_at = ? WHERE id = ? AND state = 'cut'", (now, r["id"]))

        self.db.execute("DELETE FROM responses WHERE state = 'restored' AND incident NOT IN (SELECT id FROM incidents)")     # what `clear` left to do

    def clear(self, cursor: int) -> None:
        """Forget every incident and let everybody back in. Orders to do so stay until the company has confirmed them.
        Numbers go on counting, so an old number never means a new incident."""
        with self.transaction():
            # Keep restoration orders even after their incidents are deleted.
            self.db.execute("UPDATE responses SET state = 'restoring' WHERE state IN ('wanted', 'cut')")
            self.db.execute("DELETE FROM responses WHERE state != 'restoring'")
            for table in ("incidents", "alerts", "changes", "noted"):
                self.db.execute(f"DELETE FROM {table}")
            self.meta("cursor", str(cursor))
            self.meta("learned", "[]")
            self.meta("clear", "")

    def responses(self, incident: int | None = None) -> list[dict]:
        """Return response rows in creation order, optionally for one incident."""
        where, values = ("WHERE incident = ?", (incident,)) if incident else ("", ())
        return [dict(r) for r in self.db.execute(f"SELECT * FROM responses {where} ORDER BY id", values)]

    def set_status(self, number: int, status: str, note: str = "") -> bool:
        """Save an analyst decision and return whether the incident exists."""
        if status not in STATUSES:
            raise ValueError(f"status must be one of {', '.join(STATUSES)}")
        now = clock(datetime.now(timezone.utc).timestamp())
        with self.transaction():
            # Write analyst history only when either the decision or note changes.
            old = self.db.execute("SELECT status, note FROM incidents WHERE id = ?", (number,)).fetchone()
            fresh = note if old and note != old["note"] else ""
            if old and (fresh or status != old["status"]):
                self.db.execute("UPDATE incidents SET status = ?, note = ?, updated_at = ? WHERE id = ?", (status, note or old["note"], now, number))
                self.db.execute("INSERT INTO changes(incident, at, status, note) VALUES(?, ?, ?, ?)", (number, now, status, fresh))
                if status == "false-positive" and old["status"] != status:
                    self.restore(number, shared=False)
        return old is not None

    # -- reading ----------------------------------------------------------------------------
    @staticmethod
    def _open(row: sqlite3.Row) -> dict:
        """Decode the list fields present in an incident row."""
        return {**dict(row), **{k: json.loads(row[k]) for k in LISTS if k in row.keys()}}

    def get(self, number: int) -> dict | None:
        """Find an incident by ID and decode its saved fields."""
        row = self.db.execute("SELECT * FROM incidents WHERE id = ?", (number,)).fetchone()
        return self._open(row) if row else None

    def list(self, *, since: str = "", status: str = "", most: int = 4, limit: int = 200, merged: bool = False) -> list[dict]:
        """`most` is the least urgent priority to include."""
        where, values = ["last_seen >= ?", "priority <= ?"], [since, most]
        if status:
            where.append("status = ?")
            values.append(status)
        if not merged:
            where.append("merged_into IS NULL")
        rows = self.db.execute(f"SELECT * FROM incidents WHERE {' AND '.join(where)} ORDER BY status IN ('resolved', 'false-positive'), priority, last_seen DESC LIMIT ?", (*values, limit))
        return [self._open(r) for r in rows]

    def history(self, number: int) -> list[dict]:
        """What the SIEM noticed and what people decided, in order."""
        found = [{"at": r["raised_at"], "by": "siem", "what": r["what"], "priority": r["priority"], "text": r["title"]}
                 for r in self.db.execute("SELECT * FROM alerts WHERE incident = ? ORDER BY id DESC LIMIT 200", (number,))]
        found += [{"at": r["at"], "by": "analyst", "what": r["status"], "priority": None, "text": r["note"]}
                  for r in self.db.execute("SELECT * FROM changes WHERE incident = ?", (number,))]
        steps: dict[tuple, list[str]] = {}
        for r in self.responses(number):
            if r["state"] in ("cut", "restoring", "restored") and r["done_at"]:
                steps.setdefault((r["asked_at"], "cut-off"), []).append(r["target"].partition(":")[2])
            if r["state"] == "restored":
                steps.setdefault((r["done_at"], "restored"), []).append(r["target"].partition(":")[2])
        found += [{"at": at, "by": "siem", "what": what, "priority": None, "text": ", ".join(names)} for (at, what), names in steps.items()]
        return sorted(found, key=lambda x: x["at"])

    def alerts(self, since_id: int = 0, limit: int = 100) -> list[dict]:
        """Return the newest alerts after an exclusive ID checkpoint."""
        return [{**dict(r), "events": json.loads(r["events"])} for r in self.db.execute("SELECT * FROM alerts WHERE id > ? ORDER BY id DESC LIMIT ?", (since_id, limit))]
