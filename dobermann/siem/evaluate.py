"""Plays the exercise catalogue of layer 3 in a private company, with the staff at work
around it, and compares what the live SIEM raised with what the catalogue expects.
None of these scenarios is part of the training material."""
from __future__ import annotations

import asyncio
import tempfile
from collections import defaultdict
from pathlib import Path

import numpy as np

from ..collector.collect import Collector
from ..collector.store import Store
from ..company.exercises import ACTIONS, SCENARIOS, Exercises
from .engine import Engine
from .lab.drivers import Lab, run
from .metrics import equal_error


async def _play(folder: Path, rounds: int, staff: bool, number: int, say) -> list[dict]:
    results = []
    async with Lab(number, folder / "company", activity=staff, rate=2.0) as lab:
        store = Store(folder / "events.db")
        collector, exercises = Collector(lab.state, store), Exercises(lab.company)
        collector.catch_up()
        engine = Engine(lab.state, folder)
        engine.catch_up()
        try:
            for turn in range(rounds):
                for name, scenario in SCENARIOS.items():
                    before = engine.last_alert()
                    marks = store.db.execute("SELECT coalesce(max(id), 0) FROM events").fetchone()[0]
                    people = exercises.actors(ACTIONS[scenario.actions[0]].role)
                    choice = {"actor_id": lab.rng.choice(people).username} if people and turn else {}     # first as the console does it
                    done = await exercises.run({"scenario_id": name, **choice})
                    if not done["ok"]:
                        say({"scenario": name, "problem": done["error"]})
                        continue
                    await asyncio.sleep(.4)
                    collector.catch_up()
                    engine.catch_up()
                    who = {s["actor"] for s in done["steps"]} | {s["source"] for s in done["steps"]} - {None}
                    new = [a for a in engine.incidents.alerts(before) if max(a["events"], default=0) > marks]
                    mine = [a for a in new if _touches(engine, [e for e in a["events"] if e > marks], who)]
                    score = max((c.score for c in {id(c): c for c in engine.detector.cases.by_key.values()}.values()
                                 if any(e > marks for h in c.held.values() for e in h.events) and _touches(engine, [e for h in c.held.values() for e in h.events if e > marks], who)
                                 and (c.incident is None or mine)), default=0.0)
                    results.append({"scenario": name, "expected": scenario.expected_detection, "raised": bool(mine), "score": score, "others": len(new) - len(mine),
                                    "priority": min((a["priority"] for a in mine), default=None), "what": mine[0]["title"] if mine else ""})
                    say(results[-1])
            results.append({"scenario": "", "events": store.db.execute("SELECT count(*) FROM events").fetchone()[0], "incidents": len(engine.incidents.list(limit=1000))})
        finally:
            engine.close()
            store.close()
    return results


def _touches(engine: Engine, events: list[int], who: set[str]) -> bool:
    """Do these events belong to the exercise, rather than to the staff working beside it?"""
    rows = engine.store.db.execute(f"SELECT user, src_ip FROM events WHERE id IN ({','.join('?' * len(events))})", events).fetchall()
    return any(r["user"] in who or r["src_ip"] in who for r in rows)


def evaluate(rounds: int = 3, staff: bool = True, number: int = 30, say=print) -> dict:
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        results = run(_play(Path(folder), rounds, staff, number, say))
    around = results.pop()
    wanted, plain = [r for r in results if r["expected"]], [r for r in results if not r["expected"]]
    rate, _ = equal_error(np.array([r["score"] for r in results]), np.array([r["expected"] for r in results]))
    table = defaultdict(list)
    for r in results:
        table[r["scenario"]].append(r)
    return {"detected": sum(r["raised"] for r in wanted), "attacks": len(wanted), "false_alarms": sum(r["raised"] for r in plain), "controls": len(plain),
            "equal_error_rate": rate, "staff_events": around["events"], "incidents": around["incidents"], "table": dict(table)}
