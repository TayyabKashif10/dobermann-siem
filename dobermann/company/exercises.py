"""Catalog and runner for live SIEM test cases. Expectations stay in the catalog."""
from __future__ import annotations

import asyncio
from dataclasses import dataclass
from typing import Awaitable, Callable

from . import exercise_actions as drivers


@dataclass(frozen=True)
class Action:
    title: str
    target: str
    run: Callable[[drivers.ExerciseRun], Awaitable[None]]
    role: str = "warehouse"
    location: str = "Assigned workstation"
    artifact: str = ""


ACTIONS = {
    "api-authentication": Action("Check shipment API authentication", "api01", drivers.api_authentication, "", "Simulated internet"),
    "database-boundary": Action("Check database firewall access", "db01", drivers.database_boundary, "", "Simulated internet"),
    "hr-page": Action("Check HR page access", "intra01", drivers.hr_page),
    "desktop-access": Action("Check unassigned desktop access", "rdgw01", drivers.desktop_access),
    "hr-share": Action("Check HR share access", "files01", drivers.hr_share),
    "read-canary": Action("Read the office relocation draft", "files01", drivers.read_canary),
    "remote-canary": Action("Read the office relocation draft over VPN", "vpn01, files01", drivers.remote_canary, location="Simulated internet via VPN"),
    "remote-calendar": Action("Read the holiday calendar over VPN", "vpn01, files01", drivers.remote_calendar, location="Simulated internet via VPN"),
    "print-canary": Action("Print the office relocation draft", "files01, prn01", drivers.print_canary, artifact="One job in the printer queue"),
    "print-calendar": Action("Print the holiday calendar", "files01, prn01", drivers.print_calendar, artifact="One job in the printer queue"),
    "payment-approval": Action("Check creator approval of a £1 payment", "erp01", drivers.payment_approval, "finance",
                               artifact="One pending £1 payment in the company ERP"),
}


@dataclass(frozen=True)
class Scenario:
    title: str
    actions: tuple[str, ...]
    expected_detection: bool
    evidence: str
    event_types: tuple[str, ...]
    window_seconds: int | None = None


SCENARIOS = {
    "api-authentication": Scenario("Protected API request without authentication", ("api-authentication",), True,
                                    "Primary token failure from the shipment API for the protected list.", ("auth.token.failure",)),
    "database-boundary": Scenario("External connection to an internal database", ("database-boundary",), True,
                                   "Firewall denial from the internet zone to PostgreSQL on db01.", ("network.connection.denied",)),
    "hr-page": Scenario("Restricted HR access", ("hr-page",), True,
                        "Intranet denial for the employee and the HR resource.", ("access.denied",)),
    "desktop-access": Scenario("Access to an unassigned desktop", ("desktop-access",), True,
                               "Gateway denial naming the workstation the employee does not own.", ("access.denied",)),
    "canary-read": Scenario("Canary file opened", ("read-canary",), True,
                            "Successful SMB read of public/" + drivers.CANARY + ".", ("file.read",)),
    "hr-two-resources": Scenario("Two HR access denials", ("hr-page", "hr-share"), True,
                                  "Denials on intra01 and files01 for the same employee and source IP within 30 seconds.",
                                  ("access.denied",), 30),
    "vpn-canary": Scenario("Remote session followed by canary access", ("remote-canary",), True,
                           "Canary read within 60 seconds of VPN sign-in by the same user, from the assigned VPN address.",
                           ("vpn.session.start", "file.read"), 60),
    "canary-print": Scenario("Canary read followed by a print job", ("print-canary",), True,
                             "Canary read and print job from the same workstation within 30 seconds.", ("file.read", "print.job"), 30),
    "payment-approval": Scenario("Payment creator attempts approval", ("payment-approval",), True,
                                  "Payment creation followed by a denied payment.approve action for the same employee.",
                                  ("app.payment_created", "access.denied"), 30),
    "vpn-control": Scenario("Ordinary VPN session", ("remote-calendar",), False,
                            "MFA prompt, VPN session, and an allowed calendar read from the assigned VPN address.",
                            ("auth.mfa.required", "vpn.session.start", "file.read", "vpn.session.end"), 60),
    "print-control": Scenario("Ordinary file-to-printer workflow", ("print-calendar",), False,
                              "Calendar read and print job from the same workstation within 30 seconds.", ("file.read", "print.job"), 30),
}


class Busy(Exception):
    """Another request already owns the exercise runner."""


class Exercises:
    def __init__(self, company) -> None:
        self.company = company
        self.lock = asyncio.Lock()

    def actors(self, role: str) -> list:
        if not role:
            return []
        return sorted((u for u in self.company.directory.users.values()
                       if u.kind == "employee" and u.roles == {"employee", role} and u.status == "active"
                       and u.active() and not u.locked() and not u.never_expires
                       and u.workstation in self.company.hosts and self.company.hosts[u.workstation].owner == u.username
                       and self.company.credentials.get(u.username, {}).get("password")), key=lambda u: u.workstation)

    def catalog(self) -> dict:
        return {
            "actions": [{"id": key, "title": action.title, "target": action.target, "role": action.role,
                         "location": action.location, "artifact": action.artifact} for key, action in ACTIONS.items()],
            "scenarios": [{"id": key, "title": case.title, "actions": case.actions,
                           "expected_detection": case.expected_detection, "evidence": case.evidence,
                           "event_types": case.event_types, "window_seconds": case.window_seconds}
                          for key, case in SCENARIOS.items()],
            "actors": {role: [{"id": u.username, "name": u.name, "workstation": u.workstation} for u in self.actors(role)]
                       for role in ("warehouse", "finance")},
        }

    async def run(self, selection: dict) -> dict:
        if self.lock.locked():
            raise Busy
        if not isinstance(selection, dict) or selection.keys() - {"scenario_id", "action_id", "actor_id"}:
            raise ValueError("Select a scenario or an action from the catalog.")
        actor_id = selection.get("actor_id")
        if "actor_id" in selection and (not isinstance(actor_id, str) or not actor_id):
            raise ValueError("Select an eligible employee.")
        if ("scenario_id" in selection) == ("action_id" in selection):
            raise ValueError("Select one scenario or one action.")
        if "scenario_id" in selection:
            key = selection["scenario_id"]
            if not isinstance(key, str) or key not in SCENARIOS:
                raise ValueError("Unknown scenario.")
            case = SCENARIOS[key]
            actions, title = [ACTIONS[action_id] for action_id in case.actions], case.title
        else:
            key = selection["action_id"]
            if not isinstance(key, str) or key not in ACTIONS:
                raise ValueError("Unknown action.")
            actions, title = [ACTIONS[key]], ACTIONS[key].title
        role = actions[0].role
        user = None
        if role:
            choices = self.actors(role)
            user = next((u for u in choices if actor_id is None or u.username == actor_id), None)
            if user is None:
                raise ValueError("There is no eligible employee for that selection.")
        elif actor_id is not None:
            raise ValueError("This action runs without an employee identity.")

        async with self.lock:
            run = drivers.ExerciseRun(self.company, user)
            try:
                for action in actions:
                    await action.run(run)
            except drivers.ExerciseError as error:
                return {"ok": False, "title": title, "steps": run.steps, "error": str(error)}
            return {"ok": True, "title": title, "steps": run.steps}
