"""The company's account store. Every login anywhere is checked here."""
from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json
import os
import sqlite3
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Callable

from .policy import DAY, PolicyEngine

ITERATIONS = 2000            # low on purpose: 260 accounts are created on every reset


class DirectoryError(ValueError):
    """A change that policy does not allow."""


@dataclass
class User:
    username: str
    name: str
    email: str
    kind: str = "employee"              # employee, admin, contractor, service
    dept: str = ""
    title: str = ""
    manager: str = ""
    workstation: str = ""
    phone: str = ""
    uid: int = 0
    roles: set[str] = field(default_factory=set)
    password: str = ""                  # salt$hash
    history: list[str] = field(default_factory=list)
    password_set: float = 0.0
    never_expires: bool = False
    totp_secret: str = ""
    disabled: bool = False
    status: str = "active"              # HR status: active or left
    left_on: str = ""
    expires_at: float = 0.0
    failures: list[float] = field(default_factory=list)
    locked_until: float = 0.0
    last_login: float = 0.0

    def active(self) -> bool:
        return not self.disabled and not (self.expires_at and time.time() > self.expires_at)

    def locked(self) -> bool:
        return time.time() < self.locked_until


@dataclass
class AuthResult:
    ok: bool
    reason: str
    user: User | None = None
    needs_code: bool = False
    locked_now: bool = False

    def __bool__(self) -> bool:
        return self.ok


def hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or os.urandom(12)
    return salt.hex() + "$" + hashlib.pbkdf2_hmac("sha256", password.encode(), salt, ITERATIONS).hex()


def password_matches(password: str, stored: str) -> bool:
    if "$" not in stored:
        return False
    return hmac.compare_digest(hash_password(password, bytes.fromhex(stored.split("$")[0])), stored)


class Directory:
    def __init__(self, path: Path, policy: PolicyEngine) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self.policy = policy
        self.db = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=OFF")
        self.db.execute("CREATE TABLE IF NOT EXISTS users(username TEXT PRIMARY KEY, data TEXT)")
        self.users: dict[str, User] = {}
        for _, data in self.db.execute("SELECT username, data FROM users"):
            record = json.loads(data)
            record["roles"] = set(record["roles"])
            self.users[record["username"]] = User(**record)
        self.on_auth: list[Callable[[str, str, str, str, AuthResult], None]] = []
        self.on_revoke: list[Callable[[str, str], None]] = []

    def close(self) -> None:
        self.db.close()

    # -- storage -------------------------------------------------------------
    def save(self, *users: User) -> None:
        rows = [(u.username, json.dumps({**asdict(u), "roles": sorted(u.roles)})) for u in users]
        self.db.execute("BEGIN")
        self.db.executemany("INSERT OR REPLACE INTO users VALUES(?, ?)", rows)
        self.db.execute("COMMIT")

    def add(self, user: User) -> User:
        if user.username in self.users:
            raise DirectoryError("user name is taken")
        self._check_roles(user, user.roles)
        self.users[user.username] = user
        return user

    def get(self, username: str) -> User | None:
        """Accepts 'jdoe', 'JDOE', 'BRACKENFIELD\\jdoe' or an e-mail address."""
        name = username.strip().lower().rsplit("\\", 1)[-1].split("@")[0]
        return self.users.get(name)

    def by_role(self, role: str) -> list[User]:
        return [u for u in self.users.values() if role in u.roles and u.active()]

    # -- authentication --------------------------------------------------------
    def authenticate(self, username: str, password: str, service: str, resource: str,
                     src: str = "-", code: str | None = None) -> AuthResult:
        """Password, account state, role, then one-time code. `code` may also be
        appended to the password for protocols that have no second prompt."""
        result = self._authenticate(username, password, service, resource, code)
        for listener in self.on_auth:
            listener(username, service, resource, src, result)
        return result

    def _authenticate(self, username: str, password: str, service: str, resource: str, code: str | None) -> AuthResult:
        user = self.get(username)
        if user is None:
            return AuthResult(False, "unknown user")
        if user.disabled:
            return AuthResult(False, "account disabled", user)
        if not user.active():
            return AuthResult(False, "account expired", user)
        if user.locked():
            return AuthResult(False, "account locked", user)

        needs_code = self.policy.mfa_required(user, service)
        good = password_matches(password, user.password)
        if not good and needs_code and code is None and password[-6:].isdigit():
            if password_matches(password[:-6], user.password):
                good, code = True, password[-6:]
        if not good:
            return self._fail(user, "wrong password")
        age_limit = self.policy.auth["max_age_days"] * DAY
        if user.kind != "service" and not user.never_expires and time.time() - user.password_set > age_limit:
            return AuthResult(False, "password expired", user)
        if not self.policy.authorize(user, f"login.{service}", resource):
            return AuthResult(False, "not authorised", user)
        if needs_code:
            if not code:
                return AuthResult(False, "one-time code required", user, needs_code=True)
            if not self.policy.totp_valid(user.totp_secret, code):
                failed = self._fail(user, "wrong one-time code")
                failed.needs_code = True
                return failed
        user.failures, user.locked_until, user.last_login = [], 0.0, time.time()
        self.save(user)
        return AuthResult(True, "ok", user)

    def _fail(self, user: User, reason: str) -> AuthResult:
        now, rules = time.time(), self.policy.auth
        user.failures = [t for t in user.failures if now - t < rules["lockout_window_minutes"] * 60][-20:] + [now]
        locked = len(user.failures) >= rules["lockout_threshold"] and not self.policy.exempt(user, "lockout")
        if locked:
            user.locked_until, user.failures = now + rules["lockout_minutes"] * 60, []
        self.save(user)
        return AuthResult(False, reason, user, locked_now=locked)

    # -- passwords -----------------------------------------------------------
    def set_password(self, user: User, password: str, enforce: bool = True) -> None:
        if enforce:
            problems = self.policy.password_problems(user.username, password)
            keep = self.policy.auth["history"]
            if any(password_matches(password, old) for old in [user.password, *user.history][:keep]):
                problems.append(f"must differ from your last {keep} passwords")
            if problems:
                raise DirectoryError("Password " + "; ".join(problems))
        if user.password:
            user.history = [user.password, *user.history][: self.policy.auth["history"]]
        user.password, user.password_set, user.never_expires = hash_password(password), time.time(), False
        user.failures, user.locked_until = [], 0.0
        self.save(user)

    def change_password(self, username: str, old: str, new: str) -> None:
        user = self.get(username)
        if user is None or not user.active() or user.locked():
            raise DirectoryError("The account cannot be used")
        if not password_matches(old, user.password):
            self._fail(user, "wrong password")
            raise DirectoryError("The current password is wrong")
        self.set_password(user, new)

    # -- joiner, mover, leaver ---------------------------------------------------
    def _check_roles(self, user: User, roles: set[str]) -> None:
        unknown = roles - set(self.policy.roles)
        if unknown:
            raise DirectoryError(f"unknown role: {', '.join(sorted(unknown))}")
        conflict = self.policy.role_conflict(roles)
        if conflict:
            raise DirectoryError(f"separation of duties: {conflict[0]} and {conflict[1]} may not be held together")
        if roles & set(self.policy.data["privileged_access"]["roles"]) and user.kind != "admin":
            raise DirectoryError("administrator roles need a separate administrator account")

    def set_roles(self, username: str, roles: set[str]) -> None:
        user = self._need(username)
        self._check_roles(user, roles)
        lost = user.roles - roles
        user.roles = set(roles)
        self.save(user)
        if lost:
            self._revoke(user, "roles changed")

    def join(self, username: str, name: str, dept: str, password: str, domain: str) -> User:
        problems = self.policy.password_problems(username, password)
        if problems:
            raise DirectoryError("Password " + "; ".join(problems))
        if dept not in self.policy.roles or not username.isalnum():
            raise DirectoryError("unknown department or invalid user name")
        user = self.add(User(username=username.lower(), name=name, email=f"{username.lower()}@{domain}", dept=dept,
                             title=f"{dept.title()} associate", roles={"employee", dept},
                             uid=max((u.uid for u in self.users.values()), default=10000) + 1,
                             totp_secret=new_totp_secret(username), password=hash_password(password),
                             password_set=time.time()))
        self.save(user)
        return user

    def move(self, username: str, dept: str) -> None:
        user = self._need(username)
        if dept not in self.policy.data["classification"]["shares"] or dept not in self.policy.roles:
            raise DirectoryError(f"unknown department: {dept}")
        user.dept = dept
        self.set_roles(username, {"employee", dept})
        self._revoke(user, "moved department")

    def leave(self, username: str) -> None:
        user = self._need(username)
        user.status, user.left_on = "left", dt.date.today().isoformat()
        self.set_disabled(username, True)

    def set_disabled(self, username: str, disabled: bool) -> None:
        user = self._need(username)
        user.disabled = disabled
        self.save(user)
        if disabled:
            self._revoke(user, "account disabled")

    def unlock(self, username: str) -> None:
        user = self._need(username)
        user.failures, user.locked_until = [], 0.0
        self.save(user)

    def _need(self, username: str) -> User:
        user = self.get(username)
        if user is None:
            raise DirectoryError(f"no such user: {username}")
        return user

    def _revoke(self, user: User, why: str) -> None:
        for listener in self.on_revoke:
            listener(user.username, why)


def new_totp_secret(seed: str) -> str:
    """Stable per user, so a reset does not invalidate an authenticator app."""
    import base64
    return base64.b32encode(hashlib.sha256(b"brackenfield-totp:" + seed.lower().encode()).digest()[:20]).decode()
