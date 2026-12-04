"""Plays episodes one after another in a quiet company and keeps the events each one
caused. The logs, parsing and normalising are the real ones; only the script is ours."""
from __future__ import annotations

import gzip
import json
import multiprocessing
import time
from collections import Counter
from pathlib import Path

from ...collector.collect import Collector
from ...collector.store import Store
from . import clock
from .attacks import ATTACKS
from .drivers import PROBLEMS, Lab, run
from .routines import ROUTINES


TEMPOS = (0, 0, 0, .5, 3, 8, 20, 45)                            # a script, a tool, a person in a hurry, a patient one


class Keeper:
    """Puts the company back as it was, so that every episode starts from the same place."""

    def __init__(self, lab: Lab) -> None:
        self.lab, company = lab, lab.company
        self.rules = company.fabric.dump_rules()
        self.files = {h: {p: (company.hosts[h].vfs.read(p), e.owner, e.mode) for p, e in list(company.hosts[h].vfs.walk(folder)) if not e.is_dir}
                      for h, folder in (("files01", "/srv"), ("intra01", "/var/www/intranet/uploads"), ("backup01", "/backup"))}
        self.passwords = {u.username: (u.password, list(u.history), u.password_set, u.never_expires) for u in company.directory.users.values()}

    async def restore(self) -> None:
        company = self.lab.company
        for user in company.directory.users.values():
            user.password, history, user.password_set, user.never_expires = self.passwords[user.username]
            user.history = list(history)
        self.lab.heal()
        for session in list(company.sessions.items.values()):
            company.sessions.end(session)
        if company.fabric.dump_rules() != self.rules:
            company.fabric.load_rules(self.rules)
            company.save_rules()
        company.fabric.isolated.clear()
        for host, files in self.files.items():
            disk, folder = company.hosts[host].vfs, {"files01": "/srv", "intra01": "/var/www/intranet/uploads", "backup01": "/backup"}[host]
            now = {p for p, e in list(disk.walk(folder)) if not e.is_dir}
            for path in now - files.keys():
                disk.remove(path)
            for path, (data, owner, mode) in files.items():
                if path not in now or disk.stat(path).size != len(data) or disk.read(path) != data:
                    disk.write(path, data, owner, mode)
        for host in company.hosts.values():
            for service in host.services.values():
                if not service.running:
                    await service.start()


class Recorder:
    def __init__(self, lab: Lab, data: Path) -> None:
        self.store = Store(data / "events.db")
        self.collector = Collector(lab.state, self.store)
        self.collector.catch_up()
        lab.on_pause = self.collector.catch_up
        self.last = self._newest()

    def _newest(self) -> int:
        return self.store.db.execute("SELECT coalesce(max(id), 0) FROM events").fetchone()[0]

    def take(self) -> list[dict]:
        self.collector.catch_up()
        rows = [dict(r) for r in self.store.db.execute("SELECT * FROM events WHERE id > ? ORDER BY timestamp, id", (self.last,))]
        self.last = self._newest()
        for row in rows:
            row["details"] = json.loads(row["details"])
        return rows

    def close(self) -> None:
        self.store.close()


def _work(job: tuple) -> dict:
    number, folder, plan, seed = job
    folder = Path(folder)
    out, trouble = folder / f"episodes-{number}.jsonl.gz", Counter()

    async def main() -> None:
        clock.install()
        async with Lab(number, folder / f"company-{number}", seed=seed) as lab:
            recorder, keeper = Recorder(lab, folder / f"events-{number}-{seed}"), Keeper(lab)
            with gzip.open(out, "wt", encoding="utf-8") as file:
                for family in plan:
                    bad, whole, lab.tempo = family in ATTACKS, True, lab.rng.choice(TEMPOS)
                    try:
                        await (ATTACKS if bad else ROUTINES)[family](lab)
                    except PROBLEMS as problem:
                        whole = False                           # half an attack would carry the wrong label
                        trouble[f"{type(problem).__name__}: {problem} <- {problem.__context__!r}"[:200]] += 1
                    events = recorder.take()
                    if any(e["event_type"] == "web.request" and e["details"]["status"] == 502 for e in events):
                        whole = False                           # a web server lost its database for want of a port
                        trouble["a web server could not reach what it depends on"] += 1
                    if events and whole:
                        file.write(json.dumps({"family": family, "malicious": bad, "events": events}) + "\n")
                    clock.reset()
                    await keeper.restore()
                    recorder.take()                             # anything the tidying logged belongs to nobody
            recorder.close()
    run(main())
    return dict(trouble)


def _staff(job: tuple) -> None:
    """Background: the simulated staff on their own, for a while."""
    number, folder, seconds, rate = job
    folder = Path(folder)

    async def main() -> None:
        import asyncio
        async with Lab(number, folder / f"company-{number}", activity=True, rate=rate) as lab:
            recorder = Recorder(lab, folder / f"staff-{number}")
            recorder.take()
            await asyncio.sleep(seconds)
            with gzip.open(folder / f"staff-{number}.jsonl.gz", "wt", encoding="utf-8") as file:
                file.write(json.dumps({"family": "staff", "malicious": False, "events": recorder.take()}) + "\n")
            recorder.close()
    run(main())


def record(folder: Path, per_attack: int, per_routine: int, workers: int = 8, staff_seconds: int = 120, seed: int = 1, say=print) -> None:
    import random
    folder.mkdir(parents=True, exist_ok=True)
    plan = [f for f in ATTACKS for _ in range(per_attack)] + [f for f in ROUTINES for _ in range(per_routine)]
    random.Random(seed).shuffle(plan)
    jobs = [(n, str(folder), plan[n::workers], seed * 1000 + n) for n in range(workers)]
    started = time.time()
    with multiprocessing.get_context("spawn").Pool(workers + 1) as pool:
        staff = pool.apply_async(_staff, ((workers, str(folder), staff_seconds, 8.0),))
        trouble = Counter()
        for result in pool.imap_unordered(_work, jobs):
            trouble.update(result)
        staff.get()
    say(f"{len(plan)} episodes recorded in {time.time() - started:.0f} s")
    for text, count in trouble.most_common(40):
        say(f"  {count}x {text}")
