"""Teaches the SIEM what normal work looks like, and nothing else.

1. The baseline learns the habits: who does what, how often.
2. Normal sessions are replayed through the real detector: alone, as whole simulated days,
   and as unfamiliar work, with habits that never saw this kind of work. The model is
   fitted to the cases they produce, so it knows what harmless but new work looks like.
3. The model's two settings are those that best expect a kind of work left out of it.
4. The limit is put where at most one in a hundred normal sessions exceeds it, and one in
   twenty of a kind of work left out.

The normal sessions are divided into parts. Each is judged by habits, a model and a limit
made without it, so nothing is called normal because it was learned by heart. The same goes
for whole kinds of work when unfamiliar work is measured.

Recorded attacks come in only after that, to measure what is caught. `normal_only` in
model.py refuses them anywhere earlier."""
from __future__ import annotations

import gzip
import json
import math
import multiprocessing
import random
import re
import sys
import time
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

import numpy as np

from ..company.core.settings import PROJECT
from .baseline import Baseline
from .cases import FEATURES, features
from .detector import Detector, in_order, learn
from .knowledge import Knowledge
from .lab.routines import KEPT_BACK
from .metrics import area, equal_error
from .model import FLOOR, FOLDER, Model, normal_only

PARTS = 5
TOLERATED = .01                       # share of normal sessions that may exceed the limit
UNFAMILIAR = .05                      # share of sessions of a kind of work never seen that may exceed it
SETTINGS = [(narrowest, ridge) for narrowest in (.02, .035, .05, .1, .2, .3) for ridge in (.03, .1, .3, 1.0, 3.0)]
DAYS = 8                              # simulated days per part
_shared: dict = {}


def _slim(pairs: list[tuple]) -> dict:
    """Events without what the detector never reads, repeated words held once."""
    return {sys.intern(k): sys.intern(v) if isinstance(v, str) and len(v) < 40 else v for k, v in pairs if k not in ("raw", "file_id", "collected_at")}


def load_episodes(folder: Path) -> tuple[list[dict], dict]:
    """All episodes, moved to one address range, and the address book that goes with it.
    Normal ones are dealt out over the parts, every kind of work evenly."""
    episodes, book = [], None
    for file in sorted(folder.glob("*.jsonl.gz")):
        number = re.search(r"-(\d+)\.", file.name)[1]
        source = json.loads((folder / f"company-{number}" / "hosts.json").read_text("utf-8"))
        inside, outside = source["prefix"], source["internet"]
        move = lambda text: text.replace(inside + ".", "127.10.").replace(outside + ".", "127.66.")
        book = book or json.loads(move(json.dumps(source)))
        book.update(prefix="127.10", internet="127.66")
        with gzip.open(file, "rt", encoding="utf-8") as lines:
            episodes += [json.loads(move(line), object_pairs_hook=_slim) for line in lines]
    for whole in [e for e in episodes if e["family"] == "staff"]:       # one long recording: a session per stretch of it
        episodes.remove(whole)
        events = [e for _, e in in_order(whole["events"])]
        size = math.ceil(len(events) / (2 * PARTS))
        episodes += [{**whole, "events": events[n:n + size]} for n in range(0, len(events), size)]
    dealt: dict[str, int] = defaultdict(int)
    for episode in episodes:
        episode["part"] = None if episode["malicious"] or episode["family"] in KEPT_BACK else dealt[episode["family"]] % PARTS
        dealt[episode["family"]] += 1
    return episodes, book


def total(habits: dict[tuple, dict], without_part: int | None = None, without_kind: str = "") -> Baseline:
    """The baseline of all normal work but this."""
    base = Baseline()
    for (part, family), held in habits.items():
        if part == without_part or family == without_kind:
            continue
        for name, (n, mean, spread) in held["numbers"].items():
            m, old, wide = base.numbers.get(name, [0, 0.0, 0.0])
            base.numbers[name] = [m + n, (m * old + n * mean) / (m + n), wide + spread + (mean - old) ** 2 * m * n / (m + n)]
        for group, values in held["counts"].items():
            for value, times in values.items():
                base.learn(group, value, times)
    return base


def _start(folder: str) -> None:
    """Load recorded events and inventory into the training worker's local cache."""
    episodes, book = load_episodes(Path(folder))
    _shared.update(episodes=episodes, know=Knowledge(book), bases={})


def _habits(family: str) -> dict[tuple, dict]:
    """Learn and serialize a baseline for each partition of one normal workload."""
    bases = {part: Baseline() for part in range(PARTS)}
    for episode in _shared["episodes"]:
        if episode["family"] == family:
            learn(_shared["know"], bases[episode["part"]], episode["events"])
    return {(part, family): base.dump() for part, base in bases.items()}


def _base(habits: dict, part: int | None = None, kind: str = "") -> Baseline:
    """Reuse or build a baseline with the requested partition or workload held out."""
    if (part, kind) not in _shared["bases"]:
        _shared["bases"][part, kind] = total(habits, part, kind)
    return _shared["bases"][part, kind]


def _lives(detector: Detector, events: list[dict]) -> dict[int, tuple]:
    """Every case with its features after each step: the live SIEM judges a case all along, not once at the end."""
    lives: dict[int, tuple] = {}

    def watch(case, signal) -> None:
        """Capture the case's features after a finding changes its evidence."""
        lives.setdefault(case.number, (case, []))[1].append(features(case, _shared["know"]))
    detector.feed(events, watch)
    return lives


def _sample(rows: list, chance: random.Random) -> list:
    """What the model is fitted to: how a case ended, and up to three moments on the way."""
    return rows[-1:] + chance.sample(rows[:-1], min(3, len(rows) - 1))


def _table(rows: list) -> np.ndarray:
    """Convert sample rows to a matrix with one column per model feature."""
    return np.array(rows, np.float32).reshape(-1, len(FEATURES))


def _alone(job: tuple) -> list[dict]:
    """The sessions of one kind, each by itself. `unknown`: judged as if this kind of work had never been seen."""
    family, habits, unknown = job
    found = []
    for index, episode in enumerate(_shared["episodes"]):
        if episode["family"] != family:
            continue
        base = _base(habits, None if unknown else episode["part"], family if unknown else "")
        lives = [rows for _, rows in _lives(Detector(_shared["know"], base), episode["events"]).values()]
        chance = random.Random(index)
        found.append({"family": family, "hostile": episode["malicious"], "part": episode["part"], "rows": _table([r for rows in lives for r in rows]),
                      "fit": _table([r for rows in lives for r in _sample(rows, chance)])})
    return found


def _day(job: tuple) -> list[dict]:
    """Some hours of company life put together from the sessions of one part, with or without attacks among them."""
    seed, part, attacks, habits = job
    chance, episodes = random.Random(seed), _shared["episodes"]
    work = [i for i, e in enumerate(episodes) if e["part"] == part and e["family"] != "staff"]
    staff = [i for i, e in enumerate(episodes) if e["part"] == part and e["family"] == "staff"]
    hostile = [i for i, e in enumerate(episodes) if e["malicious"]]
    chosen = chance.sample(work, min(36, len(work))) + staff + (chance.sample(hostile, 5) if attacks else [])
    start, events, origin = datetime(2026, 11, 3, 8, tzinfo=timezone.utc), [], {}
    for index in chosen:
        first = min(datetime.fromisoformat(e["timestamp"]) for e in episodes[index]["events"]).replace(microsecond=0)
        begin = start + timedelta(seconds=chance.randint(0, 6 * 3600))
        for event in episodes[index]["events"]:
            when = begin + (datetime.fromisoformat(event["timestamp"]) - first)
            events.append({**event, "id": len(events) + 1, "timestamp": when.strftime("%Y-%m-%dT%H:%M:%S.") + f"{when.microsecond // 1000:03d}Z"})
            origin[len(events)] = index
    rows, fit = defaultdict(list), defaultdict(list)
    for case, life in _lives(Detector(_shared["know"], _base(habits, part)), events).values():
        sources = {origin[e] for h in case.held.values() if h.signal.weight >= .1 for e in h.events} or {origin[e] for h in case.held.values() for e in h.events}
        bad = any(episodes[i]["malicious"] for i in sources)
        for n, i in enumerate(sorted(sources)):
            if episodes[i]["malicious"] or not bad:                 # work drawn into an attack's case is not a false alarm
                rows[i] += life
                fit[i] += [] if n else _sample(life, chance)
    return [{"family": episodes[i]["family"], "hostile": episodes[i]["malicious"], "part": part, "day": True, "rows": _table(rows[i]), "fit": _table(fit[i])} for i in chosen]


def furthest(model: Model, samples: list[dict]) -> np.ndarray:
    """The greatest distance each session reached. Nothing noticed at all is 0."""
    return np.array([model.distance(s["rows"]).max() if len(s["rows"]) else 0.0 for s in samples])


def set_limit(normal: list[dict], distances: np.ndarray, strange: list[np.ndarray] = ()) -> float:
    """`strange`: for each kind of work, how far its sessions were from a model made without it. Each kind counts the same."""
    normal_only(normal)
    limit = float(np.quantile(distances, 1 - TOLERATED))
    if len(strange):
        far, weight = np.concatenate(strange), np.concatenate([np.full(len(d), 1 / len(d) / len(strange)) for d in strange])
        order = np.argsort(far)
        limit = max(limit, float(far[order][min(np.searchsorted(np.cumsum(weight[order]), 1 - UNFAMILIAR), len(far) - 1)]))
    return limit


def leave_out(normal: list[dict], unknown: list[dict]) -> tuple[dict, dict]:
    """For every setting and kind of work, a model made without that kind: how well it expects
    that work, and how far from normal it puts each session."""
    expects, strange = defaultdict(dict), defaultdict(dict)
    for family in sorted({s["family"] for s in unknown}):
        rest, own = [s for s in normal + unknown if s["family"] != family], [s for s in unknown if s["family"] == family]
        rows = np.concatenate([s["fit"] for s in own])
        for setting in SETTINGS:
            model = Model.fit(rest, *setting)
            strange[setting][family] = furthest(model, own)
            if len(rows):
                expects[setting][family] = model.likelihood(rows)
    return expects, strange


def best(expects: dict, without: str = "") -> tuple[float, float]:
    """Choose the settings with highest mean likelihood across the included workloads."""
    return max(SETTINGS, key=lambda s: np.mean([v for f, v in expects[s].items() if f != without]))


def raised(model: Model, samples: list[dict], floors: bool) -> np.ndarray:
    """Return whether each recorded session reached the incident risk threshold."""
    return np.array([len(s["rows"]) > 0 and model.risks(s["rows"], floors).max() >= .5 for s in samples])


def train(folder: Path, out: Path = FOLDER, workers: int = 6, say=print) -> dict:
    """Fit and evaluate the model on recorded events, then save the model and baseline."""
    started = time.time()
    episodes, _ = load_episodes(folder)
    good, bad = sorted({e["family"] for e in episodes if e["part"] is not None}), sorted({e["family"] for e in episodes if e["malicious"]})
    kept = sorted({e["family"] for e in episodes} & KEPT_BACK)
    say(f"{sum(e['part'] is not None for e in episodes)} sessions of {len(good)} kinds of normal work to learn from; {sum(e['malicious'] for e in episodes)} attacks of {len(bad)} kinds kept aside for testing")
    del episodes
    with multiprocessing.get_context("spawn").Pool(workers, _start, (str(folder),)) as pool:
        flat = lambda work, jobs: [r for rows in pool.imap_unordered(work, jobs) for r in rows]
        habits = {k: v for part in pool.imap_unordered(_habits, good) for k, v in part.items()}
        normal = flat(_alone, [(f, habits, False) for f in good]) + flat(_day, [(100 * p + n, p, False, habits) for p in range(PARTS) for n in range(DAYS)])

        unknown = flat(_alone, [(f, habits, True) for f in good if f != "staff"])

        # -- learning: normal work only -----------------------------------------------------
        expects, strange = leave_out(normal, unknown)
        setting = best(expects)
        partly = [Model.fit([s for s in normal + unknown if s["part"] != p], *setting) for p in range(PARTS)]
        part_of, apart = np.array([s["part"] for s in normal]), np.zeros(len(normal))
        for p, model in enumerate(partly):
            apart[part_of == p] = furthest(model, [s for s in normal if s["part"] == p])
        for p, model in enumerate(partly):
            others = part_of != p
            model.limit = set_limit([s for s, other in zip(normal, others) if other], apart[others], list(strange[setting].values()))
        model = Model.fit(normal + unknown, *setting)
        model.limit = set_limit(normal, apart, list(strange[setting].values()))
        say(f"learned from {len(normal) + len(unknown)} normal sessions in {time.time() - started:.0f} s; settings {setting}, limit at distance {model.limit:.1f}")

        # -- testing: only now do attacks come in ----------------------------------------------
        attacks = flat(_alone, [(f, habits, False) for f in bad])
        blind = flat(_alone, [(f, habits, False) for f in kept])
        busy = flat(_day, [(5000 + 100 * p + n, p, True, habits) for p in range(PARTS) for n in range(DAYS)])
    report: dict = {}
    for name, floors in (("with_floors", True), ("detector_alone", False)):
        def share(samples: list[dict], own: bool) -> float:
            """`own`: normal work is judged by the model made without its part."""
            if not own:
                return float(raised(model, samples, floors).mean())
            return float(np.concatenate([raised(partly[p], [s for s in samples if s["part"] == p], floors) for p in range(PARTS)]).mean())
        report[name] = {"false_alarms": share([s for s in normal if not s.get("day")], True), "false_alarms_in_days": share([s for s in normal if s.get("day")], True),
                        "missed": 1 - share(attacks, False), "missed_in_days": 1 - share([s for s in busy if s["hostile"]], True)}
    single = np.array([not s.get("day") for s in normal])
    scores, truth = np.concatenate([apart[single], furthest(model, attacks)]), np.r_[np.zeros(single.sum(), bool), np.ones(len(attacks), bool)]
    report["equal_error_rate"], report["roc_area"] = equal_error(scores, truth)[0], area(scores, truth)
    report["missed_kinds"] = {f: x for f in bad if (x := 1 - float(raised(model, [s for s in attacks if s["family"] == f], True).mean()))}
    report["false_kinds"] = {f: x for f in good if (x := float(np.mean([v > partly[s["part"]].limit for s, v in zip(normal, apart) if s["family"] == f])))}

    fresh = {}                                    # each kind in turn, with settings, model and limit made without it
    for family in strange[setting]:
        own = best(expects, family)
        limit = set_limit([], apart[[s["family"] != family for s in normal]], [d for f, d in strange[own].items() if f != family])
        fresh[family] = float(np.mean([d >= limit or (len(s["rows"]) and s["rows"][:, FLOOR].max() >= .5)
                                       for d, s in zip(strange[own][family], [s for s in unknown if s["family"] == family])]))
    report["unknown_kinds"], report["false_alarms_on_unknown_work"] = fresh, float(np.mean(list(fresh.values())))

    report["blind_kinds"] = {f: float(raised(model, [s for s in blind if s["family"] == f], True).mean()) for f in kept}
    report["false_alarms_blind"] = float(np.mean(list(report["blind_kinds"].values()))) if kept else None

    model.info = {"trained": datetime.now(timezone.utc).isoformat(timespec="seconds"), "measured": report}
    model.save(out)
    (out / "baseline.json.gz").write_bytes(gzip.compress(json.dumps(total(habits).dump(), separators=(",", ":")).encode(), mtime=0))
    for title, name in (("With the policy floors", "with_floors"), ("The detector alone", "detector_alone")):
        r = report[name]
        say(f"{title}: {r['missed']:.2%} of attacks missed, {r['missed_in_days']:.2%} when hidden in a busy day; {r['false_alarms']:.2%} of normal sessions reported, {r['false_alarms_in_days']:.2%} in whole days")
    say(f"Distance alone: equal error rate {report['equal_error_rate']:.2%}, ROC area {report['roc_area']:.4f}")
    worst = lambda kinds: ", ".join(f"{k} {v:.0%}" for k, v in sorted(kinds.items(), key=lambda x: -x[1])[:12]) or "none"
    say(f"Attacks missed most: {worst(report['missed_kinds'])}")
    say(f"Normal work reported most: {worst(report['false_kinds'])}")
    say(f"A kind of normal work left out of training is reported {report['false_alarms_on_unknown_work']:.1%} of the time; most: {worst({k: v for k, v in fresh.items() if v})}")
    if kept:
        say(f"The {len(kept)} kinds of normal work kept back from everything are reported {report['false_alarms_blind']:.1%} of the time; most: {worst({k: v for k, v in report['blind_kinds'].items() if v})}")
    say(f"saved in {out} after {time.time() - started:.0f} s")
    return report


def load_baseline(folder: Path = FOLDER) -> Baseline:
    """Read the compressed normal baseline saved alongside the trained model."""
    return Baseline.load(json.loads(gzip.decompress((folder / "baseline.json.gz").read_bytes())))


RANGE = PROJECT / "siem-data" / "range"
