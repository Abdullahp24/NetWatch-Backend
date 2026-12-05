"""Data contract between the scanner/parser and the storage layer.

Whoever produces scan results (the bundled nmap XML parser, or a custom
parser/normaliser) must build a ``ScanResult`` and hand it to
``NetWatch.save_scan(...)``. Validation happens here, so bad data is
rejected before it reaches the database.
"""

from __future__ import annotations

import ipaddress
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone

VALID_PROTOCOLS = {"tcp", "udp", "sctp", "ip"}


def utc_now() -> str:
    """Current time as an ISO-8601 UTC string, e.g. ``2026-11-29T14:05:00Z``."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def epoch_to_iso(value: str | int | float | None) -> str | None:
    """Convert a Unix timestamp (as nmap writes it) to ISO-8601 UTC."""
    if value in (None, ""):
        return None
    return datetime.fromtimestamp(int(value), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _clean(text: str | None) -> str | None:
    if text is None:
        return None
    text = str(text).strip()
    return text or None


@dataclass
class PortResult:
    port: int
    protocol: str = "tcp"
    state: str = "open"
    service: str | None = None   # e.g. "ssh", "http"
    product: str | None = None   # e.g. "OpenSSH"
    version: str | None = None   # e.g. "8.9p1"
    extra_info: str | None = None

    def __post_init__(self) -> None:
        self.port = int(self.port)
        if not 0 <= self.port <= 65535:
            raise ValueError(f"port out of range: {self.port}")
        self.protocol = self.protocol.lower().strip()
        if self.protocol not in VALID_PROTOCOLS:
            raise ValueError(f"unknown protocol: {self.protocol!r}")
        self.state = self.state.lower().strip()
        self.service = _clean(self.service)
        self.product = _clean(self.product)
        self.version = _clean(self.version)
        self.extra_info = _clean(self.extra_info)


@dataclass
class HostResult:
    ip: str
    status: str = "up"           # up | down | unknown
    hostname: str | None = None
    mac: str | None = None
    vendor: str | None = None
    os_guess: str | None = None
    ports: list[PortResult] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.ip = str(ipaddress.ip_address(str(self.ip).strip()))  # raises ValueError if invalid
        self.status = self.status.lower().strip()
        self.hostname = _clean(self.hostname)
        self.mac = _clean(self.mac.upper()) if self.mac else None
        self.vendor = _clean(self.vendor)
        self.os_guess = _clean(self.os_guess)

    @property
    def open_ports(self) -> list[PortResult]:
        return [p for p in self.ports if p.state == "open"]


@dataclass
class ScanResult:
    target: str
    hosts: list[HostResult] = field(default_factory=list)
    profile: str = "imported"
    nmap_args: str | None = None
    started_at: str = field(default_factory=utc_now)
    finished_at: str | None = None

    def to_dict(self) -> dict:
        return asdict(self)
