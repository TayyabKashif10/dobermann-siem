"""The pipeline from events to scored cases:

    event -> who is behind it -> signals -> case -> features -> risk

It holds state between calls and knows nothing about files or databases, so the live
engine, the training and the tests all run exactly the same code."""
from __future__ import annotations

from collections import OrderedDict
from datetime import datetime

from .actors import FRONTS, Actors
from .baseline import Baseline, habits
from .cases import Case, Correlator, features
from .knowledge import Knowledge
from .model import Model
from .sensors import Sensors, Signal

# Many logs keep whole seconds only. Within one second, causes come before consequences.
RANK = {"firewall": 0, "vpn": 1, "directory": 2, "audit": 3, "windows": 3, "nginx": 6, "collector": 7}
SKIP = ("network.", "session.", "vpn.connect", "vpn.closed", "collector.", "process.end")


def moment(event: dict) -> float:
    """Return a normalized event's timestamp in epoch seconds."""
    return datetime.fromisoformat(event["timestamp"]).timestamp()


def in_order(events: list[dict]) -> list[tuple[float, dict]]:
    """Order events by second, source precedence, timestamp, and arrival ID."""
    timed = [(moment(e), e) for e in events]
    timed.sort(key=lambda x: (int(x[0]), RANK.get(x[1]["source"], 5), x[0], x[1]["id"]))
    return timed


def step(event: dict) -> str | None:
    """An event as one word of a story, or None if it is only an echo of another."""
    kind = event["event_type"]
    if kind.startswith(SKIP) or not event["is_primary"]:
        return None
    # A frontend's service account can log the same action as the request.
    if (event.get("user") or "").startswith("svc_") and event.get("src_host") in FRONTS:
        return None
    service = event.get("dest_service") or event["source"]
    failed = "!" if event["outcome"] in ("failure", "denied") else ""
    return f"{kind}/{service}{failed}"


class Detector:
    def __init__(self, know: Knowledge, baseline: Baseline, model: Model | None = None) -> None:
        """Initialize the actor maps, sensors, case state, and sequence history."""
        settings = know.own["correlation"]
        self.know, self.baseline, self.model = know, baseline, model
        self.actors = Actors(know)
        self.sensors = Sensors(know, baseline, self.actors)
        self.cases = Correlator(settings["idle_minutes"] * 60)
        self.half_life = settings["half_life_hours"] * 3600
        self.previous: OrderedDict[str, tuple[float, str]] = OrderedDict()       # actor -> time and last step
        self.odd: dict[str, list[tuple[float, float]]] = {}
        self.count = 0

    def feed(self, events: list[dict], watch=None) -> list[Case]:
        """Work through new events; returns the cases they touched. `watch(case, signal)` sees every step."""
        touched: dict[int, Case] = {}
        # Correlate findings as events arrive and retire cases absorbed into others.
        for t, event in in_order(events):
            for signal in self._one(t, event):
                case = self.cases.add(signal)
                for gone in case.merged:
                    touched.pop(gone.number, None)
                if odd := self.odd.pop(signal.actor.keys[0], None):
                    case.order = (case.order + odd)[-200:]
                touched[case.number] = case
                if watch:
                    watch(case, signal)
        # Score each surviving case once with all evidence from this batch.
        for case in touched.values():
            case.score = self.score(case)
        return list(touched.values())

    def _one(self, t: float, event: dict) -> list[Signal]:
        """Update detector state for one event and return the sensor findings."""
        self.count += 1
        if self.count % 5000 == 0:
            self.sensors.memory.prune(t)
            self.cases.prune(t)
            self.odd = {k: v for k, v in self.odd.items() if v and t - v[-1][0] < 7200}
        actor = self.actors.of(event, t)
        self.actors.note(event, actor, t)
        if word := step(event):
            self._record_step(actor.keys[0], t, word)
        return self.sensors.look(event, actor, t)

    def _record_step(self, key: str, t: float, word: str) -> None:
        """Remember the actor's latest action and how unusual its ordering is."""
        since, last = self.previous.get(key, (0, ""))
        before = last if t - since < 1800 else "start"
        self.previous[key] = (t, word)
        self.previous.move_to_end(key)
        if len(self.previous) > 5000:
            self.previous.popitem(last=False)

        # Keep enough sequence context to attach to a later sensor finding.
        recent = self.odd.setdefault(key, [])
        recent.append((t, self.baseline.bits(f"next:{before}", word)))
        del recent[:-60]

    def score(self, case: Case) -> float:
        """Score a correlated case with the configured model, if available."""
        return self.model.risk(features(case, self.know, self.half_life)) if self.model else 0.0


def learn(know: Knowledge, baseline: Baseline, events: list[dict]) -> None:
    """Take these events as normal."""
    previous: dict[str, tuple[float, str]] = {}
    actors = Actors(know)
    for t, event in in_order(events):
        # Learn common event shapes and numeric observations first.
        for group, value in habits(know, event):
            baseline.learn(group, value)
        if event["event_type"] == "app.payment_created":
            baseline.measure("payment", event["details"].get("amount") or 0)
        # Update attribution before recording this actor's action sequence.
        actor = actors.of(event, t)
        actors.note(event, actor, t)
        if word := step(event):
            since, last = previous.get(actor.keys[0], (0, ""))
            baseline.learn(f"next:{last if t - since < 1800 else 'start'}", word)
            previous[actor.keys[0]] = (t, word)
