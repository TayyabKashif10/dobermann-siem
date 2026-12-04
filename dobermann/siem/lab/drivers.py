"""A company of its own for practice: the attacks and routines of the lab act in it
through the same `Place` as the attack dashboard does (company/places.py)."""
from __future__ import annotations

import asyncio
import random
from pathlib import Path

from ...company.core.eventloop import CompanyLoop, quiet_disconnects
from ...company.core.settings import Settings
from ...company.places import PROBLEMS, Hands, Place, Share, Tunnel          # noqa: F401 - used by the attacks and routines
from ...company.runtime import Company, wipe_state
from . import clock


def exhausted(problem: BaseException | None) -> bool:
    """Did Windows run out of free ports (error 52), rather than the company refuse?"""
    while problem:
        if getattr(problem, "winerror", None) == 52 or getattr(problem, "errno", None) == 22:
            return True
        problem = getattr(problem, "os_error", None) or problem.__context__
    return False


class Lab(Hands):
    """A company of its own. `number` picks the address range, so several can run side by side."""

    def __init__(self, number: int, state: Path, activity: bool = False, rate: float = 1.0, seed: int = 0) -> None:
        super().__init__(rng=random.Random(seed))
        self.state = Path(state)
        wipe_state(self.state)
        self.settings = Settings(prefix=f"127.{170 + number}", internet=f"127.{210 + number}", state=self.state,
                                 console_port=19300 + number, activity=activity, activity_rate=rate)
        self.on_pause = None                                    # set by a recorder that wants to collect mid-way
        self.tempo = 0.0                                        # average seconds between two actions; needs clock.install()

    def think(self) -> None:
        if self.tempo:
            clock.advance(self.rng.expovariate(1 / self.tempo))

    async def pause(self) -> None:
        """A moment passes: a collector that is listening can catch up."""
        if self.on_pause:
            self.on_pause()
        await asyncio.sleep(0)

    async def __aenter__(self) -> "Lab":
        self.company = Company(self.settings)
        await self.company.start()
        return self

    async def __aexit__(self, *_) -> None:
        await self.company.stop()

    def heal(self) -> None:
        """Undo lockouts and changed passwords, so that one episode does not spoil the next."""
        for user in self.company.directory.users.values():
            user.failures, user.locked_until = [], 0.0


def run(main) -> object:
    """Run a coroutine on the kind of event loop the company needs."""
    loop = CompanyLoop()
    loop.set_exception_handler(quiet_disconnects)
    try:
        asyncio.set_event_loop(loop)
        return loop.run_until_complete(main)
    finally:
        loop.close()
