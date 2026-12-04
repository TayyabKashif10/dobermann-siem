"""Teaches the SIEM from recorded episodes.

1. The baseline learns what ordinary work looks like.
2. Every episode is replayed through the real detector, alone and as part of whole
   simulated days in which attacks hide among ordinary work.
3. The model learns to tell the resulting cases apart.

Everything is measured on behaviour it was not taught: whole families of attacks and of
ordinary work are held out in turn, from the model and from the baseline. So the
figures say how it does on ideas it has never met, not on repeats."""
from __future__ import annotations

import gzip
import json
import multiprocessing
import random
import re
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

import numpy as np

from ..company.core.settings import PROJECT
from .baseline import Baseline
from .cases import features
from .detector import Detector, learn
from .knowledge import Knowledge
from .metrics import area, cheapest, equal_error, rates
from .model import FOLDER, Model

FOLDS = 6
GROUPINGS = (3, 11, 12)               # the families are divided three ways, because one division can be lucky
_shared: dict = {}


def _slim(pairs: list[tuple]) -> dict:
    """Events without what the detector never reads, repeated words held once."""
    return {sys.intern(k): sys.intern(v) if isinstance(v, str) and len(v) < 40 else v for k, v in pairs if k not in ("raw", "file_id", "collected_at")}


def load_episodes(folder: Path) -> tuple[list[dict], dict]:
    """All episodes, moved to one address range, and the address book that goes with it."""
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
    return episodes, book


def total(parts: dict[str, dict], without: set[str]) -> Baseline:
    """The baseline of all families but these."""
    base = Baseline()
    for family, part in parts.items():
        for name, numbers in part["numbers"].items():
            base.numbers[name] = list(numbers)
        if family not in without:
            for group, held in part["counts"].items():
                for value, times in held.items():
                    base.learn(group, value, times)
    return base


def _start(folder: str) -> None:
    episodes, book = load_episodes(Path(folder))
    _shared.update(episodes=episodes, know=Knowledge(book), bases={})


def _habits(family: str) -> tuple[str, dict]:
    base = Baseline()
    for episode in _shared["episodes"]:
        if episode["family"] == family:
            learn(_shared["know"], base, episode["events"])
    return family, base.dump()


def _base(parts: dict, without: tuple[str, ...]) -> Baseline:
    if without not in _shared["bases"]:
        _shared["bases"][without] = total(parts, set(without))
    return _shared["bases"][without]


def _gist(case) -> str:
    """The strongest signals of a case in one line, for whoever tunes the sensors."""
    return f"{case.name}: " + ", ".join(f"{h.signal.kind} {h.signal.weight:.2f}" for h in sorted(case.held.values(), key=lambda h: -h.signal.weight)[:7])


def _split(pairs: list[tuple]) -> dict:
    return {"rows": [r for r, _ in pairs], "why": [w for _, w in pairs]}


def _alone(job) -> list[dict]:
    """One family's episodes, each on its own, judged by a baseline that never saw the family."""
    family, parts, know = job[0], job[1], _shared["know"]
    base, rows = _base(parts, (family,)), []
    for index, episode in enumerate(_shared["episodes"]):
        if episode["family"] != family or family == "staff":
            continue
        hostile, steps, detector = episode["malicious"], [], Detector(know, base)

        def watch(case, signal) -> None:
            if not hostile:
                steps.append(features(case, know))
        touched = detector.feed(episode["events"], watch)
        cases = [features(c, know) for c in touched]
        chance = random.Random(index)
        extra = chance.sample(steps, min(len(steps), 3)) if steps else []
        rows.append({"family": family, "hostile": hostile, "episode": index, "rows": cases, "extra": extra, "why": [_gist(c) for c in touched]})
    return rows


def _day(job) -> list[dict]:
    """A few hours of company life put together from single episodes, some of them hostile."""
    seed, families, parts = job
    chance, know, episodes = random.Random(seed), _shared["know"], _shared["episodes"]
    pool = defaultdict(list)
    for index, episode in enumerate(episodes):
        if episode["family"] in families:
            pool[episode["malicious"]].append(index)
    chosen = [(i, True) for i in chance.sample(pool[True], min(5, len(pool[True])))] + [(i, False) for i in chance.sample(pool[False], min(36, len(pool[False])))]
    start, events, origin = datetime(2026, 11, 3, 8, tzinfo=timezone.utc), [], {}

    def place(index: int, at: float, stretch: float = 1) -> None:
        first = datetime.fromisoformat(episodes[index]["events"][0]["timestamp"])
        first = first.replace(microsecond=0)
        for event in episodes[index]["events"]:
            moved = dict(event, id=len(events) + 1)
            when = start + timedelta(seconds=at) + (datetime.fromisoformat(event["timestamp"]) - first) * stretch
            moved["timestamp"] = when.strftime("%Y-%m-%dT%H:%M:%S.") + f"{when.microsecond // 1000:03d}Z"
            events.append(moved)
            origin[moved["id"]] = index
    for index, _ in chosen:
        place(index, chance.randint(0, 6 * 3600))
    for index, episode in enumerate(episodes):
        if episode["family"] == "staff":
            place(index, chance.randint(0, 5 * 3600))
    detector = Detector(know, _base(parts, tuple(sorted(families - {"staff"}))))
    seen = {}

    def watch(case, signal) -> None:
        seen[case.number] = case
    detector.feed(events, watch)
    gone = {m.number for c in seen.values() for m in c.merged}
    best = {}
    for number, case in seen.items():
        if number in gone:
            continue
        sources = {origin[e] for h in case.held.values() if h.signal.weight >= .1 for e in h.events}
        hostile = any(episodes[i]["malicious"] for i in sources)
        row = features(case, know)
        for i in sources:
            if episodes[i]["malicious"] or not hostile:
                best.setdefault(i, []).append((row, _gist(case)))
    result = [{"family": episodes[i]["family"], "hostile": bad, "episode": f"{seed}/{i}", "rows": [r for r, _ in best.get(i, [])], "extra": [], "day": True, "why": [w for _, w in best.get(i, [])]} for i, bad in chosen]
    return result + [{"family": "staff", "hostile": False, "episode": f"{seed}/staff", "extra": [], "day": True, **_split([x for i, rs in best.items() if episodes[i]["family"] == "staff" for x in rs])}]


def table(samples: list[dict]) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Rows, labels and weights. Every family counts the same, however often it was played."""
    rows, labels, families = [], [], []
    for s in samples:
        for row in s["rows"] + s["extra"]:
            if s["hostile"] and row[0] < .1:
                continue                                        # a bystander case inside an attack teaches nothing
            rows.append(row)
            labels.append(s["hostile"])
            families.append(s["family"])
    counts = Counter(families)
    size = {True: len({s["family"] for s in samples if s["hostile"]}), False: len({s["family"] for s in samples if not s["hostile"]})}
    weights = [len(rows) / counts[f] / size[l] / 2 for f, l in zip(families, labels)]
    return np.array(rows, np.float32), np.array(labels, np.float32), np.array(weights, np.float32)


def judge(model: Model, samples: list[dict], mix: float | None = None) -> np.ndarray:
    """One number per episode: its riskiest case. Nothing noticed at all is the lowest score."""
    if mix is not None:
        model.mix = mix
    flat = [r for s in samples for r in s["rows"]]
    values, out, at = model.blend(np.array(flat, np.float32)) if flat else [], [], 0
    for s in samples:
        n = len(s["rows"])
        out.append(max(values[at:at + n], default=-9.0) if n else -9.0)
        at += n
    return np.array(out)


def families_apart(families: list[str], seed: int = 3) -> list[set[str]]:
    shuffled = sorted(families)
    random.Random(seed).shuffle(shuffled)
    return [set(shuffled[n::FOLDS]) for n in range(FOLDS)]


def train(folder: Path, out: Path = FOLDER, workers: int = 6, say=print, details: list | None = None) -> dict:
    started = time.time()
    episodes, _ = load_episodes(folder)
    good, bad = sorted({e["family"] for e in episodes if not e["malicious"]}), sorted({e["family"] for e in episodes if e["malicious"]})
    say(f"{len(episodes)} episodes, {sum(len(e['events']) for e in episodes)} events, {len(bad)} kinds of attack, {len(good)} kinds of ordinary work")
    folds = [a | b for seed in GROUPINGS for a, b in zip(families_apart(bad, seed), reversed(families_apart([g for g in good if g != "staff"], seed)))]
    with multiprocessing.get_context("spawn").Pool(workers, _start, (str(folder),)) as pool:
        parts = dict(pool.imap_unordered(_habits, good))
        alone = [r for rows in pool.imap_unordered(_alone, [(f, parts) for f in good + bad]) for r in rows]
        days = [r for rows in pool.imap_unordered(_day, [(100 * n + k, fold | {"staff"}, parts) for n, fold in enumerate(folds) for k in range(16)]) for r in rows]
    say(f"replayed in {time.time() - started:.0f} s: {len(alone)} episodes alone, {len(days)} within {16 * len(folds)} mixed days")
    samples = alone + days

    # -- measure on families that were held out ----------------------------------------------
    held, models = [], []
    for number, fold in enumerate(folds):
        rest = [s for s in samples if s["family"] not in fold]
        models.append(Model.train(*table(rest)))
        held.append([s for s in samples if s["family"] in fold and (not s.get("day") or int(s["episode"].split("/")[0]) // 100 == number)])
    truth = np.array([s["hostile"] for part in held for s in part])
    flat = [s for part in held for s in part]
    best = None
    for mix in (0, .2, .35, .5, .65, .8, 1.0):
        scores = np.concatenate([judge(m, part, mix) for m, part in zip(models, held)])
        rate, cut = equal_error(scores, truth)
        say(f"  learned share {mix:4.2f}: equal error rate {rate:6.2%}, ROC area {area(scores, truth):.4f}")
        if best is None or rate < best[0]:
            best = (rate, mix, cut, scores)
    rate, mix, equal, scores = best
    cut = cheapest(scores, truth)
    missed, false = rates(scores, truth, cut)
    say(f"chosen: learned share {mix}, held-out equal error rate {rate:.2%}; running where a miss costs three false alarms: {missed:.2%} missed, {false:.2%} false alarms")
    report = {"held_out": {"equal_error_rate": rate, "roc_area": area(scores, truth), "missed": missed, "false_alarms": false, "episodes": len(truth)}, "families": {}}
    for family in sorted(set(bad) | set(good)):
        mine = np.array([s["family"] == family for s in flat])
        if mine.any():
            report["families"][family] = {"hostile": family in bad, "error": float(np.mean((scores[mine] >= cut) != (family in bad))), "episodes": int(mine.sum())}
    for name, value in sorted(report["families"].items(), key=lambda x: -x[1]["error"])[:22]:
        if value["error"]:
            say(f"    {'missed' if value['hostile'] else 'false '} {value['error']:6.1%}  {name}")

    if details is not None:
        details += [{**s, "score": float(x - cut)} for s, x in zip(flat, scores)]

    # -- the one that is kept has seen everything ------------------------------------------------
    model = Model.train(*table(samples), mix=mix, cut=0.0)
    model.cut = cut
    model.info = {"trained": datetime.now(timezone.utc).isoformat(timespec="seconds"), "measured": report}
    model.save(out)
    (out / "baseline.json.gz").write_bytes(gzip.compress(json.dumps(total(parts, set()).dump(), separators=(",", ":")).encode(), mtime=0))
    say(f"saved in {out} after {time.time() - started:.0f} s")
    return report


def load_baseline(folder: Path = FOLDER) -> Baseline:
    return Baseline.load(json.loads(gzip.decompress((folder / "baseline.json.gz").read_bytes())))


RANGE = PROJECT / "siem-data" / "range"
