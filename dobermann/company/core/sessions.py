"""Live sessions of every kind, so that disabling a user really ends them."""
from __future__ import annotations

import secrets
import time
from dataclasses import dataclass, field
from typing import Any, Callable


@dataclass
class Session:
    id: str
    user: str
    service: str
    host: str
    src: str
    close: Callable[[], Any] | None = None
    data: dict = field(default_factory=dict)
    started: float = field(default_factory=time.time)
    seen: float = field(default_factory=time.time)


class Sessions:
    def __init__(self, idle_seconds: float) -> None:
        """Initialize the active session registry and inactivity limit."""
        self.idle_seconds = idle_seconds
        self.items: dict[str, Session] = {}

    def open(self, user: str, service: str, host: str, src: str, close: Callable[[], Any] | None = None, **data) -> Session:
        """Allocate a session and register it under a new token."""
        session = Session(secrets.token_urlsafe(24), user, service, host, src, close, data)
        self.items[session.id] = session
        return session

    def get(self, session_id: str | None, service: str) -> Session | None:
        """Look up and refresh a session; an idle one is ended instead."""
        session = self.items.get(session_id or "")
        if session is None or session.service != service:
            return None
        if time.time() - session.seen > self.idle_seconds:
            self.end(session)
            return None
        session.seen = time.time()
        return session

    def end(self, session: Session) -> None:
        """Remove a session and run its connection cleanup once."""
        if self.items.pop(session.id, None) and session.close:
            try:
                session.close()
            except Exception:
                pass

    def end_user(self, username: str) -> int:
        """End all sessions for a user and return how many were found."""
        mine = [s for s in self.items.values() if s.user == username]
        for session in mine:
            self.end(session)
        return len(mine)

    def end_host(self, host: str) -> None:
        """End every session attached to a host."""
        for session in [s for s in self.items.values() if s.host == host]:
            self.end(session)

    def sweep(self) -> None:
        """Close sessions whose last activity predates the idle cutoff."""
        cutoff = time.time() - self.idle_seconds
        for session in [s for s in self.items.values() if s.seen < cutoff]:
            self.end(session)
