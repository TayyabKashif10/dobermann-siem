"""Runs everything together: the collector (unless one is running already), the engine,
the responder and the web page. Each has a thread and its own database connection."""
from __future__ import annotations

import asyncio
import threading
import time
from pathlib import Path

from ..collector.collect import AlreadyRunning, Collector, Lock
from ..collector.store import Store
from .engine import Engine
from .respond import Responder
from .web import Page


class Service:
    def __init__(self, state: Path, data: Path, port: int = 8901, interval: float = 1.0, say=print) -> None:
        self.state, self.data, self.port, self.interval, self.say = Path(state), Path(data), port, interval, say
        self.stopping, self.collecting = threading.Event(), threading.Event()
        self.problem: BaseException | None = None

    def run(self) -> None:
        """Until Ctrl+C, or until something breaks."""
        lock = Lock(self.data / "siem.lock")                    # two engines on one database would raise everything twice
        threads = [threading.Thread(target=self._guard, args=(work,), daemon=True) for work in (self._collect, self._detect, self._respond)]
        try:
            for thread in threads:
                thread.start()
            asyncio.run(self._serve())
        except KeyboardInterrupt:
            pass
        finally:
            self.stopping.set()
            for thread in threads:
                thread.join(20)
            lock.release()
        if self.problem:
            raise self.problem

    def _guard(self, work) -> None:
        try:
            work()
        except BaseException as problem:                        # noqa: BLE001 - handed to the main thread
            self.problem = problem
            self.stopping.set()

    def _collect(self) -> None:
        try:
            lock = Lock(self.data / "collector.lock")
        except AlreadyRunning:
            self.say("   A collector is running already; reading what it stores.")
            self.collecting.set()
            return
        store = Store(self.data / "events.db")
        collector = Collector(self.state, store)
        try:
            collector.started()
            cleaned = 0.0
            while not self.stopping.is_set():
                if time.monotonic() - cleaned > 3600 or not cleaned:
                    collector.purge()
                    cleaned = time.monotonic()
                collector.catch_up()
                self.collecting.set()
                self.stopping.wait(self.interval)
        finally:
            collector.stopped()
            store.close()
            lock.release()

    def _detect(self) -> None:
        while not ((self.state / "hosts.json").exists() and (self.data / "events.db").exists() and self.collecting.is_set()):
            if self.stopping.wait(.5):
                return
        engine, seen = Engine(self.state, self.data), 0
        try:
            seen = engine.last_alert()
            while not self.stopping.is_set():
                count = engine.step()
                for alert in reversed(engine.incidents.alerts(seen)):
                    seen = alert["id"]
                    self.say(alert)
                if not count:
                    self.stopping.wait(self.interval)
        finally:
            engine.close()

    def _respond(self) -> None:
        responder = Responder(self.state, self.data, self.port)
        try:
            responder.run(self.stopping)
        finally:
            responder.close()

    async def _serve(self) -> None:
        page = Page(self.data, self.port, self.state)
        if self.port:
            await page.start()
        try:
            while not self.stopping.is_set():
                await asyncio.sleep(.3)
        finally:
            await page.stop()
