"""Where the company runs: address ranges, state folder, console port."""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[3]
PACKAGE = Path(__file__).resolve().parents[1]
ASSETS = PROJECT / "dobermann" / "assets"        # fonts both dashboards use
OPERATOR_IP = "127.0.0.1"


@dataclass
class Settings:
    prefix: str = "127.10"            # company network, first two octets
    internet: str = "127.66"          # where outsiders come from
    state: Path = field(default_factory=lambda: PROJECT / "var")
    console_port: int = 8900
    activity: bool = True
    activity_rate: float = 1.0        # average employee actions per second

    def __post_init__(self) -> None:
        self.state = Path(self.state)
        for prefix in (self.prefix, self.internet):
            require_loopback(f"{prefix}.0.1")
        if self.prefix == self.internet or "127.0" in (self.prefix, self.internet):
            raise ValueError("company and internet ranges must differ and must not be 127.0")


def require_loopback(ip: str) -> str:
    """The company is deliberately vulnerable, so it may only exist on this PC."""
    if not ipaddress.ip_address(ip).is_loopback:
        raise ValueError(f"refusing to use non-loopback address {ip}")
    return ip
