"""Carries out what the engine decided: tells the company whom to cut off or let back in.
Orders wait in the incident database until the company has confirmed them."""
from __future__ import annotations

import http.client
import json
import threading
import time
from pathlib import Path

from .incidents import Incidents

HELLO = 2.0                         # seconds between signs of life, also the pause after a failure


class Responder:
    def __init__(self, state: Path, data: Path, port: int = 0) -> None:
        """Open the incident store and remember the company state directory."""
        self.state, self.port = Path(state), port
        self.incidents = Incidents(Path(data) / "siem.db")

    def close(self) -> None:
        """Close the responder's incident database connection."""
        self.incidents.close()

    def run(self, stopping: threading.Event) -> None:
        """Deliver pending response orders and send periodic heartbeats until stopped."""
        said = 0.0
        while not stopping.is_set():
            orders = self.incidents.orders()
            if orders or time.monotonic() - said >= HELLO:
                said = time.monotonic()
                if not self.tell(orders) and stopping.wait(HELLO):
                    return
            stopping.wait(.2)

    def tell(self, orders: list[dict]) -> bool:
        """One conversation with the company. False if it is not answering."""
        try:
            console = json.loads((self.state / "hosts.json").read_text("utf-8"))["console"]
            link = http.client.HTTPConnection("127.0.0.1", console, timeout=10)
            try:
                link.request("POST", "/api/siem", json.dumps({"port": self.port, "orders": orders}), {"Content-Type": "application/json"})
                answer = link.getresponse()
                if answer.status != 200:
                    return False
                held = json.loads(answer.read())["cut_off"]
            finally:
                link.close()
        except (OSError, ValueError, KeyError, http.client.HTTPException):
            return False
        self.incidents.confirmed(orders, set(held))
        return True
