"""Keeps the detector running on live events: reads what the collector stored, raises
and updates incidents, and goes on learning what is normal from whatever stays quiet."""
from __future__ import annotations

import gzip
import json
import time
from collections import Counter, deque
from pathlib import Path

from ..collector.store import Store, event_from_row
from .baseline import Baseline
from .cases import NOTABLE, Case
from .sensors import Signal
from .detector import Detector, learn, moment
from .incidents import Incidents, clock, culprits, describe
from .knowledge import Knowledge
from .model import FOLDER, Model
from .train import load_baseline

BATCH = 5000
RIPE = 900                          # seconds an event must stay unsuspicious before it counts as normal
RAISE = .5
MATERIAL = .25


class Engine:
    def __init__(self, state: Path, data: Path, trained: Path = FOLDER) -> None:
        """Open the live stores and reconstruct the detector from the last checkpoint."""
        self.state, self.data, self.trained = Path(state), Path(data), trained
        self.store = Store(self.data / "events.db", read_only=True)
        self.incidents = Incidents(self.data / "siem.db")
        self.model = Model.load(trained)
        self.habits = self.data / "normal.json.gz"
        if self.habits.exists():
            self.baseline = Baseline.load(json.loads(gzip.decompress(self.habits.read_bytes())))
        else:
            self.baseline = load_baseline(trained)
        self.know = Knowledge.load(self.state)
        self.detector = Detector(self.know, self.baseline, self.model)
        self.cursor = int(self.incidents.meta("cursor") or 0)
        self.stood_out: dict[int, tuple[float, str]] = {}   # log lines a sensor noticed, for the live log
        self.waiting: deque = deque()                       # events that may turn out to be normal
        self.book_time = (self.state / "hosts.json").stat().st_mtime_ns
        self.kept_at, self.processed = time.monotonic(), 0
        self._resume()

    def close(self) -> None:
        """Save the normal baseline and close both database connections."""
        self.keep()
        self.store.close()
        self.incidents.close()

    def keep(self) -> None:
        """Persist the learned baseline and update its save timer."""
        self.habits.write_bytes(gzip.compress(json.dumps(self.baseline.dump(), separators=(",", ":")).encode()))
        self.kept_at = time.monotonic()

    def _watch(self, case: Case, signal: Signal) -> None:
        """Keep the strongest notable signal for each related log line."""
        if signal.weight >= NOTABLE:
            for event in signal.events:
                if signal.weight > self.stood_out.get(event, (0, ""))[0]:
                    self.stood_out[event] = (round(signal.weight, 2), signal.title)

    # -- reading ------------------------------------------------------------------------------
    def _events(self, after: int, until: int | None = None, limit: int = BATCH) -> list[dict]:
        """Read an arrival-ordered batch between two event checkpoints."""
        rows = self.store.db.execute(
            "SELECT * FROM events WHERE id > ? AND id <= ? ORDER BY id LIMIT ?",
            (after, until or 2 ** 62, limit),
        ).fetchall()
        return [event_from_row(row) for row in rows]

    def _resume(self) -> None:
        """After a restart, walk the last day again without raising anything, so that slow
        attacks keep their history, and tie the cases back to the incidents they became."""
        if not self.cursor:
            return
        # Anchor the replay window to the most recent event already processed.
        newest = self.store.db.execute("SELECT max(timestamp) FROM events WHERE id <= ?", (self.cursor,)).fetchone()[0]
        if not newest:
            self.cursor = 0                                # the event store was started afresh
            return
        since = clock(moment({"timestamp": newest}) - self.know.own["correlation"]["memory_hours"] * 3600)
        first = self.store.db.execute("SELECT min(id) FROM events WHERE timestamp >= ? AND id <= ?", (since, self.cursor)).fetchone()[0]
        at = max((first or 1) - 1, self.cursor - 300_000)
        while events := self._events(at, self.cursor):
            self.detector.feed(events, self._watch)
            at = events[-1]["id"]
        with self.incidents.transaction():
            self.incidents.note(self.stood_out)
        self.stood_out = {}
        self._reconnect_cases(since)

    def _reconnect_cases(self, since: str) -> None:
        """Match replayed cases to saved incidents using shared evidence IDs."""
        known = {}
        for incident in self.incidents.list(since=since, limit=1000):
            known.update(dict.fromkeys(incident["events"], incident["id"]))
        # A case may have several correlation keys. Reconnect each case once.
        cases = {case.number: case for case in self.detector.cases.by_key.values()}
        for case in cases.values():
            found = Counter(known[event] for held in case.held.values() for event in held.events if event in known)
            case.incident = found.most_common(1)[0][0] if found else None
            case.fresh, case.merged = [], []

    def last_alert(self) -> int:
        """Return the last alert ID, or zero if no alert has been saved."""
        return self.incidents.db.execute("SELECT coalesce(max(id), 0) FROM alerts").fetchone()[0]

    # -- one round ----------------------------------------------------------------------------------
    def step(self) -> int:
        """Handle a batch of new events. Returns how many there were."""
        # Apply a dashboard reset and refresh inventory before reading the batch.
        if self.incidents.meta("clear"):
            self.clear()
        self._reload()
        events = self._events(self.cursor)
        if events:
            cases = self.detector.feed(events, self._watch)
            self._save_batch(cases, events[-1]["id"])
            self.processed += len(events)
            self._learn(events)

        # Analyst feedback and maintenance also run when there are no new events.
        self._feedback()
        if time.monotonic() - self.kept_at > 600:
            self.keep()
            oldest = self.store.db.execute("SELECT min(id) FROM events").fetchone()[0]
            self.incidents.db.execute("DELETE FROM noted WHERE event < ?", (oldest or 0,))      # their lines are past retention
        return len(events)

    def _save_batch(self, cases: list[Case], cursor: int) -> None:
        """Commit the batch's incident updates and event checkpoint together."""
        with self.incidents.transaction():
            for case in cases:
                self._raise(case)
            self.incidents.note(self.stood_out)
            self.incidents.meta("cursor", str(cursor))
            self.incidents.meta("last_run", clock(time.time()))
        self.stood_out.clear()
        self.cursor = cursor

    def catch_up(self) -> int:
        """Process batches until the event store is caught up."""
        total = 0
        while count := self.step():
            total += count
        return total

    def clear(self) -> None:
        """Start afresh: no log lines, no incidents, nobody cut off, nobody suspected, and only the trained idea of normal.
        The collector keeps its place in the company's logs, so old lines do not come back."""
        # Delete only the events present at the reset boundary.
        newest = max(self.store.db.execute("SELECT coalesce(max(id), 0) FROM events").fetchone()[0], self.cursor)
        store = Store(self.data / "events.db")
        try:
            store.db.execute("DELETE FROM events WHERE id <= ?", (newest,))
        finally:
            store.close()
        # Rebuild the detector with the trained baseline and the existing session map.
        self.habits.unlink(missing_ok=True)
        self.baseline, actors = load_baseline(self.trained), self.detector.actors
        self.detector = Detector(self.know, self.baseline, self.model)
        self.detector.actors = self.detector.sensors.actors = actors        # who sits behind which address is no suspicion, and VPN sessions go on
        self.waiting.clear()
        self.cursor = newest
        self.incidents.clear(newest)                            # last, because it also marks the request as done

    def _reload(self) -> None:
        """Refresh the inventory used by each part of the live detector."""
        try:
            changed = (self.state / "hosts.json").stat().st_mtime_ns
            if changed != self.book_time:
                self.know = self.detector.know = Knowledge.load(self.state)
                self.detector.actors.know = self.detector.sensors.know = self.know
                self.book_time = changed
        except (OSError, ValueError, KeyError):             # the company is being rebuilt
            pass

    def _raise(self, case: Case) -> None:
        """Open or update an incident when a case has material new evidence."""
        now = clock(time.time())
        fresh = [signal for signal in case.fresh if signal.weight >= MATERIAL]
        before = case.incident
        joined = {c.incident for c in case.merged if c.incident and c.incident != before}
        case.fresh, case.merged = [], []
        if case.score < RAISE and not before and not joined:
            return
        # Preserve an existing incident ID when combining cases.
        if before is None and joined:
            before = min(joined)
            joined.discard(before)
        old = self.incidents.get(before) if before else None
        if old and old["status"] in ("resolved", "false-positive") and not old["merged_into"]:
            if not fresh:
                return
            old = before = None                             # an analyst closed it; this is something new
        if old and not fresh and not joined:
            return                                          # nothing new worth telling

        # Keep the most severe assessment and move earlier responses and alerts.
        facts = describe(case, self.know, self.detector)
        if old:
            facts["priority"], facts["risk"] = min(facts["priority"], old["priority"]), max(facts["risk"], old["risk"])
        case.incident = self.incidents.save(before, facts, now)
        for gone in joined:
            self.incidents.merge(gone, case.incident, now)
        # Report the strongest new finding and queue any policy-driven response.
        lead = max(fresh, key=lambda s: s.weight, default=None)
        if not old:
            what = "opened"
        elif facts["priority"] < old["priority"]:
            what = "raised"
        else:
            what = "joined" if joined else "evidence"
        evidence = [event for signal in fresh for event in signal.events] or facts["events"]
        self.incidents.alert(
            case.incident, facts, what, lead.title if lead else facts["title"], evidence, case.last, now,
        )
        rules = self.know.own["response"]
        contain = bool(rules["cut_off"]) and facts["priority"] <= rules["least_priority"]
        self.incidents.cut_off(
            case.incident, culprits(case, self.know), now, contain,
            again=any(signal.success for signal in fresh),
        )

    # -- learning ---------------------------------------------------------------------------------------
    def _learn(self, events: list[dict]) -> None:
        """Hold recent events until they are old enough to consider for learning."""
        self.waiting.extend((moment(e), e) for e in events)
        newest, quiet = max(t for t, _ in self.waiting), []
        while self.waiting and (newest - self.waiting[0][0] > RIPE or len(self.waiting) > 200_000):
            t, event = self.waiting.popleft()
            if not event["details"].get("after_tampering") and not self._suspect(event, t):
                quiet.append(event)
        if quiet:
            learn(self.know, self.baseline, quiet)

    def _suspect(self, event: dict, t: float) -> bool:
        """Nothing done by anyone under suspicion may become normal."""
        if event["outcome"] in ("denied", "failure"):
            return True
        for key in self.detector.actors.of(event, t).keys:
            case = self.detector.cases.by_key.get(key)
            if case and (case.incident or case.score > .3):
                return True
        return False

    def _feedback(self) -> None:
        """An analyst closed something as a false positive: that behaviour is normal after all."""
        done = set(json.loads(self.incidents.meta("learned") or "[]"))
        rows = [r["id"] for r in self.incidents.db.execute("SELECT id FROM incidents WHERE status = 'false-positive'") if r["id"] not in done]
        for number in rows:
            wanted = self.incidents.get(number)["events"][-400:]
            found = self.store.db.execute(f"SELECT * FROM events WHERE id IN ({','.join('?' * len(wanted))})", wanted).fetchall()
            # Decode once. Repeated learning gives reviewed evidence more weight.
            events = [event_from_row(row) for row in found]
            for _ in range(6):
                learn(self.know, self.baseline, events)
        if rows:
            self.incidents.meta("learned", json.dumps(sorted(done | set(rows))))
            self.keep()
