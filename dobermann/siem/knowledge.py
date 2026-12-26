"""What the SIEM knows about the company: who is who, which machine is whose, how
sensitive a thing is. Taken from the address book, the written policy and siem.yaml."""
from __future__ import annotations

import json
from fnmatch import fnmatchcase
from pathlib import Path

import yaml

from ..collector.normalize import Inventory
from ..company.core.settings import PACKAGE

SYSTEM = {"root", "www-data", "postgres", "system", "daemon"}
DEPARTMENTS = {"ops": "operations", "whs": "warehouse", "sal": "sales", "fin": "finance", "hr": "hr", "it": "it", "sup": "support"}
LEVEL = {"public": 0.0, "internal": 0.1, "confidential": 0.55, "restricted": 1.0}


class Knowledge:
    def __init__(self, book: dict) -> None:
        """Combine the address book, company policy, and SIEM settings into lookup tables."""
        plan = yaml.safe_load((PACKAGE / "company.yaml").read_text("utf-8"))
        policy = yaml.safe_load((PACKAGE / "policies.yaml").read_text("utf-8"))
        self.own = yaml.safe_load((Path(__file__).parent / "siem.yaml").read_text("utf-8"))
        self.inventory = Inventory(book, plan)
        self.domain = self.inventory.domain
        self.owner = {name: h.get("owner", "") for name, h in book["hosts"].items() if h.get("owner")}
        self.role = {name: h.get("role", "") for name, h in book["hosts"].items()}
        self.desk = {user: name for name, user in self.owner.items()}
        self.shares, self.tables = policy["classification"]["shares"], policy["classification"]["tables"]
        self.jump = self.own["jump_host"]
        self.servers = {h for h in self.inventory.ip_of if not h.startswith("ws-")}

    @classmethod
    def load(cls, state: Path) -> "Knowledge":
        """Load company knowledge from the current host address book."""
        return cls(json.loads((Path(state) / "hosts.json").read_text("utf-8")))

    # -- people ---------------------------------------------------------------------
    def kind(self, user: str | None) -> str:
        """Classify an account using workstation ownership and account naming."""
        if not user:
            return "none"
        if user in SYSTEM:
            return "system"
        if user.startswith("adm-"):
            return "admin"
        if user.startswith("ext-"):
            return "contractor"
        if user.startswith("svc_"):
            return "service"
        if user in self.desk:
            return "employee"
        return "customer" if "@" in user else "unknown"

    def dept(self, user: str | None) -> str:
        """Look up a user's department from their assigned workstation."""
        return DEPARTMENTS.get(self.desk.get(user or "", "--").split("-")[1], "")

    def peers(self, user: str | None) -> str:
        """The group whose habits this account should share."""
        kind = self.kind(user)
        if kind == "employee":
            return self.dept(user) or kind
        if kind == "service":
            return user
        return kind

    def at_own_desk(self, user: str | None, host: str | None) -> bool:
        """Check whether the user or their admin account owns this workstation."""
        return bool(user and host) and self.owner.get(host) == user.removeprefix("adm-")

    # -- things ----------------------------------------------------------------------
    def criticality(self, host: str | None) -> float:
        """Return the configured importance of a host, with a default for unknown hosts."""
        return self.own["criticality"].get(host, 0.3 if host else 0.0)

    def share_level(self, path: str) -> float:
        """Find the sensitivity score for the share at the root of a path."""
        return LEVEL[self.shares.get(path.lstrip("/").split("/")[0], "internal")]

    def table_level(self, database: str, table: str) -> float:
        """Find the sensitivity score for a named database table."""
        name = f"{database}.{table}"
        return LEVEL[self.tables.get(name) or next((v for k, v in self.tables.items() if fnmatchcase(name, k)), "internal")]

    def is_decoy(self, path: str) -> bool:
        """Check whether the normalized path matches a configured decoy suffix."""
        return any(path.replace("\\", "/").lower().endswith(d.lower()) for d in self.own["decoys"])

    def is_secret(self, path: str) -> bool:
        """Check whether the normalized path matches a configured sensitive-file suffix."""
        return any(path.replace("\\", "/").lower().endswith(d.lower()) for d in self.own["secrets"])
