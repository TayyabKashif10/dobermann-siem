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
        """Configure the live workers, dashboard, and shared shutdown signals."""
        self.state, self.data, self.port, self.interval, self.say = Path(state), Path(data), port, interval, say
        self.stopping, self.collecting = threading.Event(), threading.Event()
        self.problem: BaseException | None = None

    def run(self) -> None:
        """Until Ctrl+C, or until something breaks."""
        lock = Lock(self.data / "siem.lock")                    # two engines on one database would raise everything twice
        workers = (self._collect, self._detect, self._respond)
        threads = [threading.Thread(target=self._guard, args=(work,), daemon=True) for work in workers]
        started = []
        try:
            # Keep each database connection in its worker and serve HTTP on this thread.
            for thread in threads:
                thread.start()
                started.append(thread)
            asyncio.run(self._serve())
        except KeyboardInterrupt:
            pass
        finally:
            # Release the service lease after the started workers have had time to stop.
            self.stopping.set()
            for thread in started:
                thread.join(20)
            lock.release()
        if self.problem:
            raise self.problem

    def _guard(self, work) -> None:
        """Capture a worker exception and ask the other workers to stop."""
        try:
            work()
        except BaseException as problem:                        # noqa: BLE001 - handed to the main thread
            self.problem = problem
            self.stopping.set()

    def _collect(self) -> None:
        """Own the collector lease and poll logs unless another collector is active."""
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
        """Process incoming events and publish new alerts until shutdown."""
        hosts = self.state / "hosts.json"
        events = self.data / "events.db"
        # Resolve company state and collector readiness before opening the engine.
        while not (hosts.exists() and events.exists() and self.collecting.is_set()):
            if self.stopping.wait(.5):
                return
        engine = Engine(self.state, self.data)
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
        """Run the response worker and close its connection on exit."""
        responder = Responder(self.state, self.data, self.port)
        try:
            responder.run(self.stopping)
        finally:
            responder.close()

    async def _serve(self) -> None:
        """Run the dashboard until the service is signaled to stop."""
        page = Page(self.data, self.port, self.state)
        if self.port:
            await page.start()
        try:
            while not self.stopping.is_set():
                await asyncio.sleep(.3)
        finally:
            await page.stop()
