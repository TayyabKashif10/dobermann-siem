"""Keeps the detector running on live events: reads what the collector stored, raises
and updates incidents, and goes on learning what is normal from whatever stays quiet."""
from __future__ import annotations

import gzip
import json
import time
from collections import Counter, deque
from pathlib import Path

from ..collector.store import Store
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
        self.state, self.data, self.trained = Path(state), Path(data), trained
        self.store = Store(self.data / "events.db", read_only=True)
        self.incidents = Incidents(self.data / "siem.db")
        self.model = Model.load(trained)
        self.habits = self.data / "normal.json.gz"
        self.baseline = Baseline.load(json.loads(gzip.decompress(self.habits.read_bytes()))) if self.habits.exists() else load_baseline(trained)
        self.know = Knowledge.load(self.state)
        self.detector = Detector(self.know, self.baseline, self.model)
        self.cursor = int(self.incidents.meta("cursor") or 0)
        self.stood_out: dict[int, tuple[float, str]] = {}   # log lines a sensor noticed, for the live log
        self.waiting: deque = deque()                       # events that may turn out to be normal
        self.book_time = (self.state / "hosts.json").stat().st_mtime_ns
        self.kept_at, self.processed = time.monotonic(), 0
        self._resume()

    def close(self) -> None:
        self.keep()
        self.store.close()
        self.incidents.close()

    def keep(self) -> None:
        self.habits.write_bytes(gzip.compress(json.dumps(self.baseline.dump(), separators=(",", ":")).encode()))
        self.kept_at = time.monotonic()

    def _watch(self, case: Case, signal: Signal) -> None:
        if signal.weight >= NOTABLE:
            for event in signal.events:
                if signal.weight > self.stood_out.get(event, (0, ""))[0]:
                    self.stood_out[event] = (round(signal.weight, 2), signal.title)

    # -- reading ------------------------------------------------------------------------------
    def _events(self, after: int, until: int | None = None, limit: int = BATCH) -> list[dict]:
        rows = self.store.db.execute("SELECT * FROM events WHERE id > ? AND id <= ? ORDER BY id LIMIT ?", (after, until or 2 ** 62, limit)).fetchall()
        return [{**dict(r), "details": json.loads(r["details"])} for r in rows]

    def _resume(self) -> None:
        """After a restart, walk the last day again without raising anything, so that slow
        attacks keep their history, and tie the cases back to the incidents they became."""
        if not self.cursor:
            return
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
        self.incidents.db.execute("BEGIN IMMEDIATE")
        self.incidents.note(self.stood_out)
        self.incidents.db.execute("COMMIT")
        self.stood_out = {}
        known = {}
        for incident in self.incidents.list(since=since, limit=1000):
            known.update(dict.fromkeys(incident["events"], incident["id"]))
        for case in {c.number: c for c in self.detector.cases.by_key.values()}.values():
            found = Counter(known[e] for h in case.held.values() for e in h.events if e in known)
            case.incident = found.most_common(1)[0][0] if found else None
            case.fresh, case.merged = [], []

    def last_alert(self) -> int:
        return self.incidents.db.execute("SELECT coalesce(max(id), 0) FROM alerts").fetchone()[0]

    # -- one round ----------------------------------------------------------------------------------
    def step(self) -> int:
        """Handle a batch of new events. Returns how many there were."""
        if self.incidents.meta("clear"):
            self.clear()
        self._reload()
        events = self._events(self.cursor)
        if events:
            cases = self.detector.feed(events, self._watch)
            self.incidents.db.execute("BEGIN IMMEDIATE")
            try:
                for case in cases:
                    self._raise(case)
                self.incidents.note(self.stood_out)
                self.stood_out = {}
                self.cursor = events[-1]["id"]
                self.incidents.meta("cursor", str(self.cursor))
                self.incidents.meta("last_run", clock(time.time()))
                self.incidents.db.execute("COMMIT")
            except BaseException:
                self.incidents.db.execute("ROLLBACK")
                raise
            self.processed += len(events)
            self._learn(events)
        self._feedback()
        if time.monotonic() - self.kept_at > 600:
            self.keep()
            oldest = self.store.db.execute("SELECT min(id) FROM events").fetchone()[0]
            self.incidents.db.execute("DELETE FROM noted WHERE event < ?", (oldest or 0,))      # their lines are past retention
        return len(events)

    def catch_up(self) -> int:
        total = 0
        while count := self.step():
            total += count
        return total

    def clear(self) -> None:
        """Start afresh: no log lines, no incidents, nobody cut off, nobody suspected, and only the trained idea of normal.
        The collector keeps its place in the company's logs, so old lines do not come back."""
        newest = max(self.store.db.execute("SELECT coalesce(max(id), 0) FROM events").fetchone()[0], self.cursor)
        store = Store(self.data / "events.db")
        try:
            store.db.execute("DELETE FROM events WHERE id <= ?", (newest,))
        finally:
            store.close()
        self.habits.unlink(missing_ok=True)
        self.baseline, actors = load_baseline(self.trained), self.detector.actors
        self.detector = Detector(self.know, self.baseline, self.model)
        self.detector.actors = self.detector.sensors.actors = actors        # who sits behind which address is no suspicion, and VPN sessions go on
        self.waiting.clear()
        self.cursor = newest
        self.incidents.clear(newest)                            # last, because it also marks the request as done

    def _reload(self) -> None:
        try:
            changed = (self.state / "hosts.json").stat().st_mtime_ns
            if changed != self.book_time:
                self.know = self.detector.know = Knowledge.load(self.state)
                self.detector.actors.know = self.detector.sensors.know = self.know
                self.book_time = changed
        except (OSError, ValueError, KeyError):             # the company is being rebuilt
            pass

    def _raise(self, case: Case) -> None:
        now, fresh = clock(time.time()), [s for s in case.fresh if s.weight >= MATERIAL]
        before = case.incident
        joined = {c.incident for c in case.merged if c.incident and c.incident != before}
        case.fresh, case.merged = [], []
        if case.score < RAISE and not before and not joined:
            return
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
        facts = describe(case, self.know, self.detector)
        if old:
            facts["priority"], facts["risk"] = min(facts["priority"], old["priority"]), max(facts["risk"], old["risk"])
        case.incident = self.incidents.save(before, facts, now)
        for gone in joined:
            self.incidents.merge(gone, case.incident, now)
        lead = max(fresh, key=lambda s: s.weight, default=None)
        what = "opened" if not old else "raised" if facts["priority"] < old["priority"] else "joined" if joined else "evidence"
        self.incidents.alert(case.incident, facts, what, lead.title if lead else facts["title"], [e for s in fresh for e in s.events] or facts["events"], case.last, now)
        rules = self.know.own["response"]
        self.incidents.cut_off(case.incident, culprits(case, self.know), now, bool(rules["cut_off"]) and facts["priority"] <= rules["least_priority"],
                               again=any(s.success for s in fresh))

    # -- learning ---------------------------------------------------------------------------------------
    def _learn(self, events: list[dict]) -> None:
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
            for _ in range(6):
                learn(self.know, self.baseline, [{**dict(r), "details": json.loads(r["details"])} for r in found])
        if rows:
            self.incidents.meta("learned", json.dumps(sorted(done | set(rows))))
            self.keep()
