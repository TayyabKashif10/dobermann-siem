"""Joins signals into cases. A case is one line of activity: everything done by the same
person, machine or address, and by whatever they moved on to, on any host. Two cases
become one the moment something links them."""
from __future__ import annotations

import itertools
import math
from collections import Counter
from dataclasses import dataclass

from .knowledge import Knowledge
from .sensors import Signal

TACTICS = ["discovery", "initial-access", "credential-access", "execution", "persistence", "privilege-escalation", "defense-evasion", "lateral-movement", "collection",
           "command-and-control", "exfiltration", "impact", "policy-violation"]
STAGE = {"discovery": 1, "initial-access": 1, "credential-access": 2, "execution": 2, "persistence": 3, "privilege-escalation": 3, "defense-evasion": 3, "lateral-movement": 4,
         "command-and-control": 4, "collection": 5, "exfiltration": 6, "impact": 6, "policy-violation": 0}
NOTABLE = .15                              # weaker signals are context, not evidence
AGAIN = .45                                # doing something this bad a second time is news again
FEATURES = (["evidence", "strongest", "second", "third", "notable_kinds", "weak_sum", "tactics", "stage", "climb", "floor", "novel", "novel_sum", "odd_order", "odd_order_peak",
             "sensitive", "critical_reach", "repeat", "refused_share", "succeeded", "hosts", "accounts", "minutes", "signals"]
            + [f"t_{t}" for t in TACTICS] + ["is_internet", "is_vpn", "is_admin", "is_service", "is_contractor", "is_unknown", "is_employee"])


@dataclass
class Held:
    """One signal as the case remembers it: the strongest form seen, and how often."""
    signal: Signal
    first: float
    last: float
    count: int
    events: list[int]

    def add(self, signal: Signal) -> bool:
        """True if this says something new."""
        stronger = signal.weight > self.signal.weight + .04
        if signal.weight >= self.signal.weight:
            self.signal = signal
        self.last, self.count = max(self.last, signal.time), self.count + 1
        self.events = list(dict.fromkeys(self.events + signal.events))[-120:]
        return stronger


class Case:
    numbers = itertools.count(1)

    def __init__(self) -> None:
        """Create an empty case with a process-local identity."""
        self.number = next(Case.numbers)
        self.keys: set[str] = set()
        self.held: dict[tuple[str, str], Held] = {}
        self.order: list[tuple[float, float]] = []            # how odd each step was after the one before
        self.first, self.last = math.inf, 0.0
        self.names: Counter = Counter()
        self.score = 0.0
        self.incident: int | None = None
        self.fresh: list[Signal] = []                          # new since the last look
        self.merged: list[Case] = []

    def add(self, signal: Signal) -> None:
        """Retain a finding and mark it as new when it changes the case."""
        # Multiple findings for the same kind and mark share one evidence record.
        key = (signal.kind, signal.mark)
        if key not in self.held:
            self.held[key] = Held(signal, signal.time, signal.time, 1, list(signal.events))
            self.fresh.append(signal)
        elif self.held[key].add(signal) or signal.weight >= AGAIN:
            self.fresh.append(signal)
        self.first, self.last = min(self.first, signal.time), max(self.last, signal.time)
        if signal.weight >= .1:
            self.names[signal.actor.name] += signal.weight

    def absorb(self, other: "Case") -> None:
        """Merge another case's evidence, timeline, and correlation keys."""
        # Combine matching findings without counting their strongest signal twice.
        for key, held in other.held.items():
            if key in self.held:
                mine = self.held[key]
                mine.first, count = min(mine.first, held.first), mine.count + held.count
                mine.events = held.events + mine.events
                mine.add(held.signal)
                mine.count = count
            else:
                self.held[key] = held
        # Preserve attribution and any pending changes for incident reporting.
        self.keys |= other.keys
        self.order += other.order
        self.names += other.names
        self.fresh += other.fresh
        self.first, self.last = min(self.first, other.first), max(self.last, other.last)
        self.merged.append(other)

    @property
    def name(self) -> str:
        """Choose the actor supported by the most evidence, or a stable key."""
        if self.names:
            return self.names.most_common(1)[0][0]
        return min(self.keys, default="?").split(":", 1)[-1]

    def limited_to(self, events: set[int]) -> "Case":
        """The same case as it would look from these events alone (for measuring)."""
        part = Case()
        part.keys, part.order = set(self.keys), self.order
        for key, held in self.held.items():
            if held.signal.events and events.intersection(held.events):
                part.held[key] = held
                part.first, part.last = min(part.first, held.first), max(part.last, held.last)
        return part


def _signal_strengths(case: Case, half_life: float) -> dict[str, float]:
    """Combine recency-weighted findings that share a signal kind."""
    weights: dict[str, list[float]] = {}
    for held in case.held.values():
        age = case.last - held.last
        weight = held.signal.weight * .5 ** (age / half_life)
        weights.setdefault(held.signal.kind, []).append(weight)

    # Give the strongest finding full weight and discount other marks of that kind.
    strength = {}
    for kind, values in weights.items():
        values.sort(reverse=True)
        left = 1 - values[0]
        for extra in values[1:6]:
            left *= 1 - .3 * extra
        strength[kind] = 1 - left
    return strength


def features(case: Case, know: Knowledge, half_life: float = 12 * 3600) -> list[float]:
    """Summarize a case in the trained model's feature order."""
    held = list(case.held.values())
    if not held:
        return [0.0] * len(FEATURES)

    # Measure the strength of evidence across signal kinds and tactics.
    strength = _signal_strengths(case, half_life)
    ranked = sorted(strength.values(), reverse=True) + [0, 0, 0]
    notable = [h for h in held if h.signal.weight >= NOTABLE]
    evidence = 1 - math.prod(1 - w for w in ranked if w >= NOTABLE)
    tactic = {t: max((strength[h.signal.kind] for h in held if h.signal.tactic == t), default=0.0) for t in TACTICS}
    # Walk the stronger findings in time order to count forward stage changes.
    strong = sorted((h for h in held if h.signal.weight >= .25), key=lambda h: h.first)
    climb = highest = 0
    for h in strong:
        if (stage := STAGE[h.signal.tactic]) > highest:
            climb, highest = climb + 1, stage
    since = [bits for t, bits in case.order if case.last - t < 7200]
    top = sorted(since, reverse=True)[:5]
    done = [h for h in notable if h.signal.success]
    refused = sum(not h.signal.success for h in notable) * ranked[0]      # one trivial refusal is not "everything was refused"
    kinds = {h.signal.actor.kind for h in held}
    zones = {h.signal.actor.zone for h in held}
    novel = [h.signal.bits for h in held if h.signal.bits]
    # Name each value here so its position is controlled only by FEATURES.
    values = {
        "evidence": evidence,
        "strongest": ranked[0],
        "second": ranked[1],
        "third": ranked[2],
        "notable_kinds": sum(w >= NOTABLE for w in ranked),
        "weak_sum": sum(w for w in ranked if w < NOTABLE),
        "tactics": sum(v >= .25 for v in tactic.values()),
        "stage": max((STAGE[h.signal.tactic] for h in strong), default=0),
        "climb": climb,
        "floor": max((h.signal.floor for h in held), default=0),
        "novel": max(novel, default=0),
        "novel_sum": min(sum(novel), 60),
        "odd_order": sum(top) / 5,
        "odd_order_peak": max(since, default=0),
        "sensitive": max((h.signal.value * h.signal.weight for h in held), default=0),
        "critical_reach": max((know.criticality(h.signal.host) * h.signal.weight for h in done), default=0),
        "repeat": math.log1p(max((h.count for h in notable), default=0)),
        "refused_share": refused / max(len(notable), 1),
        "succeeded": float(bool(done)),
        "hosts": len({h.signal.host for h in notable}),
        "accounts": len({h.signal.actor.user for h in held if h.signal.actor.user}),
        "minutes": math.log1p((case.last - case.first) / 60),
        "signals": math.log1p(len(held)),
        **{f"t_{name}": weight for name, weight in tactic.items()},
        "is_internet": float("internet" in zones),
        "is_vpn": float("vpn" in zones),
        **{f"is_{kind}": float(kind in kinds) for kind in ("admin", "service", "contractor", "unknown", "employee")},
    }
    return [values[name] for name in FEATURES]


class Correlator:
    def __init__(self, idle: float = 3600) -> None:
        """Index live cases by correlation key and set their base idle limit."""
        self.idle = idle
        self.by_key: dict[str, Case] = {}

    def patience(self, case: Case) -> float:
        """Strong evidence is not forgotten over a coffee: a slow intruder counts on that."""
        return self.idle * (12 if any(h.signal.weight >= .4 for h in case.held.values()) else 1)

    def find(self, keys, t: float) -> list[Case]:
        """Find distinct cases with matching keys that are still active."""
        found = []
        for key in keys:
            case = self.by_key.get(key)
            if case and t - case.last <= self.patience(case) and case not in found:
                found.append(case)
        return found

    def add(self, signal: Signal) -> Case:
        """Find or create a case, merge linked cases, and add the signal."""
        keys = signal.actor.keys + signal.link
        cases = self.find(keys, signal.time)
        # Prefer a case that already has an incident, then compare its evidence.
        case = max(cases, key=lambda c: (c.incident is not None, c.score, len(c.held))) if cases else Case()
        for other in cases:
            if other is not case:
                case.absorb(other)
                for key in other.keys:
                    self.by_key[key] = case
        # Point the signal's keys at the surviving case as well.
        case.keys.update(keys)
        for key in keys:
            self.by_key[key] = case
        case.add(signal)
        return case

    def prune(self, t: float) -> None:
        """Remove index entries for cases past their idle limit."""
        for key in [k for k, c in self.by_key.items() if t - c.last > self.patience(c)]:
            del self.by_key[key]
