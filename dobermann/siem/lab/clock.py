"""A clock that can be put forward, for this process only. People pause between actions;
a recording that had to wait for them would take days. Everything the company and the
collector read the time from goes through here, so their logs, lockouts, sessions and
one-time codes agree with each other."""
from __future__ import annotations

import datetime
import time
import types

from ...collector import collect

_time, _strftime, _localtime = time.time, time.strftime, time.localtime
ahead = 0.0


def now() -> float:
    return _time() + ahead


class Shifted(datetime.datetime):
    @classmethod
    def now(cls, tz=None):
        return datetime.datetime.fromtimestamp(now(), tz)


def install() -> None:
    time.time = now
    time.localtime = lambda seconds=None: _localtime(now() if seconds is None else seconds)
    time.strftime = lambda form, moment=None: _strftime(form, _localtime(now()) if moment is None else moment)
    collect.dt = types.SimpleNamespace(**{**vars(datetime), "datetime": Shifted})


def advance(seconds: float) -> None:
    global ahead
    ahead += seconds


def reset() -> None:
    global ahead
    ahead = 0.0
