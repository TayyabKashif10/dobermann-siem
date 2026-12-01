"""The policy engine: RBAC decisions, authentication rules and the compliance audit."""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import hmac
import re
import struct
import time
from collections import deque
from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import Path
from typing import TYPE_CHECKING

import yaml
from jinja2 import Environment

if TYPE_CHECKING:
    from .directory import Directory, User

DAY = 86400


@dataclass
class Finding:
    check: str
    subject: str
    detail: str
    policy: str
    severity: str = "violation"          # or "exception"

    def as_dict(self) -> dict:
        return self.__dict__.copy()


class PolicyEngine:
    def __init__(self, path: Path) -> None:
        self.data = yaml.safe_load(path.read_text("utf-8"))
        self.auth = self.data["authentication"]
        self.mfa = self.data["mfa"]
        self.roles: dict[str, dict] = self.data["roles"]
        self.levels: list[str] = self.data["classification"]["levels"]
        self.decisions: deque[dict] = deque(maxlen=400)
        self._compiled: dict[tuple, tuple] = {}

    # -- RBAC ----------------------------------------------------------------
    def _rules(self, user: "User") -> tuple[list, list, int]:
        key = (user.username, tuple(sorted(user.roles)), user.dept, user.workstation)
        if key not in self._compiled:
            allow, deny, clearance = [], [], 0
            fill = {"{self}": user.username, "{dept}": user.dept or "-", "{workstation}": user.workstation or "-"}
            for role in user.roles:
                spec = self.roles.get(role)
                if not spec:
                    continue
                clearance = max(clearance, self.levels.index(spec["clearance"]))
                for bucket, lines in ((allow, spec.get("allow", [])), (deny, spec.get("deny", []))):
                    for line in lines:
                        action, resource = line.split(" ", 1)
                        for token, value in fill.items():
                            resource = resource.replace(token, value)
                        bucket.append((action, resource))
            self._compiled[key] = (allow, deny, clearance)
        return self._compiled[key]

    def label(self, action: str, resource: str) -> str | None:
        """Data label of a share or table, or None for things that carry no label."""
        rules = self.data["classification"]
        if action.startswith("share."):
            return rules["shares"].get(resource, "restricted")
        if action in ("db.read", "db.write"):
            if resource in rules["tables"]:
                return rules["tables"][resource]
            return next((v for k, v in rules["tables"].items() if fnmatchcase(resource, k)), "restricted")
        return None

    def check(self, user: "User | None", action: str, resource: str) -> tuple[bool, str]:
        """Pure decision with its reason. Denies by default."""
        if user is None:
            return False, "no such user"
        if not user.active():
            return False, "account is not active"
        allow, deny, clearance = self._rules(user)

        def hit(rules: list) -> bool:
            return any(fnmatchcase(action, a) and fnmatchcase(resource, r) for a, r in rules)

        if hit(deny):
            return False, "denied by role"
        if not hit(allow):
            return False, "no role grants this"
        label = self.label(action, resource)
        if label and self.levels.index(label) > clearance:
            return False, f"{label} data is above clearance"
        return True, "granted by role"

    def authorize(self, user: "User | None", action: str, resource: str, quiet: bool = False) -> bool:
        ok, why = self.check(user, action, resource)
        if not quiet or not ok:
            self.decisions.append({"time": time.time(), "user": user.username if user else "-", "action": action,
                                   "resource": resource, "ok": ok, "why": why})
        return ok

    # -- exceptions ----------------------------------------------------------
    def exempt(self, user: "User", policy: str) -> bool:
        """Exceptions stay in force until someone removes them, even past their end date.
        That gap between paper and practice is what the audit reports."""
        return any(e["policy"] == policy and e["role"] in user.roles for e in self.data["exceptions"])

    # -- authentication rules --------------------------------------------------
    def mfa_required(self, user: "User", service: str) -> bool:
        needed = service in self.mfa["services"] or user.kind in self.mfa["account_kinds"]
        return needed and not self.exempt(user, "mfa")

    def password_problems(self, username: str, password: str) -> list[str]:
        problems = []
        if len(password) < self.auth["min_length"]:
            problems.append(f"must have at least {self.auth['min_length']} characters")
        classes = sum(bool(re.search(p, password)) for p in (r"[a-z]", r"[A-Z]", r"\d", r"[^A-Za-z0-9]"))
        if classes < self.auth["min_character_classes"]:
            problems.append(f"must use {self.auth['min_character_classes']} of: lower case, upper case, digits, symbols")
        if username.lower() in password.lower():
            problems.append("must not contain the user name")
        return problems

    def role_conflict(self, roles: set[str]) -> tuple[str, str] | None:
        for pair in self.data["separation_of_duties"]:
            if set(pair) <= roles:
                return tuple(pair)
        return None

    # -- one-time codes (RFC 6238) ---------------------------------------------
    def totp(self, secret: str, at: float | None = None) -> str:
        counter = int((time.time() if at is None else at) // self.mfa["step_seconds"])
        digest = hmac.new(base64.b32decode(secret), struct.pack(">Q", counter), hashlib.sha1).digest()
        offset = digest[-1] & 15
        return f"{(struct.unpack('>I', digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"

    def totp_valid(self, secret: str, code: str) -> bool:
        now, step = time.time(), self.mfa["step_seconds"]
        return any(hmac.compare_digest(self.totp(secret, now + drift * step), code) for drift in (-1, 0, 1))

    # -- documents -------------------------------------------------------------
    def documents(self) -> list[dict]:
        env = Environment(trim_blocks=True, lstrip_blocks=True)
        return [{**doc, "body": env.from_string(doc["body"]).render(**self.data).strip()} for doc in self.data["documents"]]

    # -- audit -----------------------------------------------------------------
    def audit(self, directory: "Directory", configuration: list[Finding] = ()) -> list[Finding]:
        """Compare practice with policy. `configuration` carries host-level findings."""
        found: list[Finding] = []
        departments = {"operations", "warehouse", "sales", "finance", "hr", "it", "support"}
        privileged = set(self.data["privileged_access"]["roles"])
        prefix = self.data["privileged_access"]["account_prefix"]
        for user in directory.users.values():
            if user.status == "left" and not user.disabled:
                found.append(Finding("leaver-enabled", user.username, f"left on {user.left_on} but the account still works", "IS-02"))
            if user.never_expires and user.kind != "service":
                age = int((time.time() - user.password_set) / DAY)
                found.append(Finding("stale-password", user.username, f"password is {age} days old and exempt from expiry", "IS-03"))
            if user.kind == "employee":
                extra = (user.roles & departments) - {user.dept}
                if extra:
                    found.append(Finding("role-creep", user.username, f"works in {user.dept} but still holds {', '.join(sorted(extra))}", "IS-02"))
            if user.kind != "admin" and user.roles & privileged:
                found.append(Finding("privileged-role", user.username, "holds an administrator role on an ordinary account", "IS-04"))
            if user.kind == "admin" and not user.username.startswith(prefix):
                found.append(Finding("admin-naming", user.username, f"administrator account does not start with {prefix}", "IS-04"))
            if user.kind == "contractor" and not user.expires_at:
                found.append(Finding("no-end-date", user.username, "contractor account has no end date", "IS-10"))
            conflict = self.role_conflict(user.roles)
            if conflict:
                found.append(Finding("role-conflict", user.username, f"holds both {conflict[0]} and {conflict[1]}", "IS-02"))
        today = dt.date.today()
        for item in self.data["exceptions"]:
            lapsed = item["expires"] < today
            found.append(Finding(f"exception-{item['policy']}", f"role {item['role']}",
                                 f"{item['id']}: {item['reason']}; ended {item['expires']} but is still applied" if lapsed
                                 else f"{item['id']}: {item['reason']}; until {item['expires']}",
                                 "IS-03", "violation" if lapsed else "exception"))
        return found + list(configuration)
