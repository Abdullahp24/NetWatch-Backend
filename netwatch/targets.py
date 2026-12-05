"""Scan-target validation (safety gate).

Only plain IP addresses and CIDR networks are accepted, and only when they
fall entirely inside an instructor-approved range. Hostnames, nmap range
syntax (10.0.0.1-50) and anything starting with '-' are rejected, which
also prevents injecting extra nmap options through the target field.
"""

from __future__ import annotations

import ipaddress
from typing import Iterable

from . import config
from .errors import InvalidTargetError, TargetNotAllowedError

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


def ip_sort_key(ip: str) -> tuple[int, int]:
    """Sort IPs numerically (so 192.168.1.9 comes before 192.168.1.10)."""
    try:
        addr = ipaddress.ip_address(ip)
        return (addr.version, int(addr))
    except ValueError:
        return (99, 0)


def parse_target(target: str) -> Network:
    text = (target or "").strip()
    if not text:
        raise InvalidTargetError("Scan target is empty.")
    try:
        return ipaddress.ip_network(text, strict=False)
    except ValueError:
        raise InvalidTargetError(
            f"Invalid target {target!r}: use an IP address (192.168.10.5) "
            "or CIDR network (192.168.10.0/24)."
        ) from None


def format_network(net: Network) -> str:
    """Single hosts as a bare IP, networks as CIDR."""
    if net.num_addresses == 1:
        return str(net.network_address)
    return net.with_prefixlen


def normalize_target(target: str) -> str:
    """Canonical form used in the database; falls back to the raw text."""
    try:
        return format_network(parse_target(target))
    except InvalidTargetError:
        return (target or "").strip() or "unknown"


def validate_target(
    target: str,
    approved_ranges: Iterable[str],
    max_addresses: int | None = None,
) -> str:
    """Return the normalized target, or raise if it must not be scanned."""
    net = parse_target(target)
    approved = [ipaddress.ip_network(c, strict=False) for c in approved_ranges]
    if not approved:
        raise TargetNotAllowedError(
            "No approved ranges are configured. Add the instructor-approved "
            "lab range first (e.g. `python -m netwatch range add 192.168.10.0/24`)."
        )
    if not any(net.version == a.version and net.subnet_of(a) for a in approved):
        allowed = ", ".join(format_network(a) for a in approved)
        raise TargetNotAllowedError(f"{format_network(net)} is outside the approved ranges ({allowed}).")

    limit = max_addresses if max_addresses is not None else config.max_target_addresses()
    if net.num_addresses > limit:
        raise InvalidTargetError(
            f"{format_network(net)} has {net.num_addresses} addresses; the limit is {limit}. "
            "Scan a smaller subnet."
        )
    return format_network(net)
