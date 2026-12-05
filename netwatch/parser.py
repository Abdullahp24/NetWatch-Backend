"""Reference parser: nmap XML (``-oX``) -> ``ScanResult``.

This is the default adapter that makes the pipeline work end to end.
The parsing/normalisation owner can extend or replace it; the only
requirement is to return a ``netwatch.models.ScanResult``.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

from .errors import ParseError
from .models import HostResult, PortResult, ScanResult, epoch_to_iso, utc_now
from .targets import normalize_target


def parse_nmap_xml(
    source: str | bytes | Path,
    *,
    target: str | None = None,
    profile: str = "imported",
) -> ScanResult:
    """Parse nmap XML given as text, bytes, or a file path."""
    root = _load_root(source)
    if root.tag != "nmaprun":
        raise ParseError(f"Not nmap XML output (root element is <{root.tag}>).")

    args = root.get("args")
    finished = root.find("runstats/finished")
    hosts: list[HostResult] = []
    for host_el in root.findall("host"):
        host = _parse_host(host_el)
        if host is not None:
            hosts.append(host)

    return ScanResult(
        target=normalize_target(target or _target_from_args(args) or "unknown"),
        hosts=hosts,
        profile=profile,
        nmap_args=args,
        started_at=epoch_to_iso(root.get("start")) or utc_now(),
        finished_at=epoch_to_iso(finished.get("time")) if finished is not None else None,
    )


def _load_root(source: str | bytes | Path) -> ET.Element:
    try:
        if isinstance(source, bytes):
            return ET.fromstring(source)
        if isinstance(source, str) and source.lstrip().startswith("<"):
            return ET.fromstring(source)
        path = Path(source)
        if not path.is_file():
            raise ParseError(f"XML file not found: {path}")
        return ET.parse(path).getroot()
    except ET.ParseError as exc:
        raise ParseError(f"Malformed nmap XML (was the scan interrupted?): {exc}") from None


def _target_from_args(args: str | None) -> str | None:
    # nmap places targets last, e.g. "nmap -T4 -F -oX - 192.168.10.0/24"
    if not args:
        return None
    last = args.split()[-1]
    return None if last.startswith("-") else last


def _parse_host(el: ET.Element) -> HostResult | None:
    ip = mac = vendor = None
    for addr in el.findall("address"):
        kind = addr.get("addrtype")
        if kind in ("ipv4", "ipv6") and ip is None:
            ip = addr.get("addr")
        elif kind == "mac":
            mac, vendor = addr.get("addr"), addr.get("vendor")
    if ip is None:
        return None

    status_el = el.find("status")
    hostname_el = el.find("hostnames/hostname")
    os_el = el.find("os/osmatch")

    ports: list[PortResult] = []
    for port_el in el.findall("ports/port"):
        state_el = port_el.find("state")
        svc = port_el.find("service")
        ports.append(
            PortResult(
                port=int(port_el.get("portid")),
                protocol=port_el.get("protocol", "tcp"),
                state=state_el.get("state", "unknown") if state_el is not None else "unknown",
                service=svc.get("name") if svc is not None else None,
                product=svc.get("product") if svc is not None else None,
                version=svc.get("version") if svc is not None else None,
                extra_info=svc.get("extrainfo") if svc is not None else None,
            )
        )

    return HostResult(
        ip=ip,
        status=status_el.get("state", "unknown") if status_el is not None else "unknown",
        hostname=hostname_el.get("name") if hostname_el is not None else None,
        mac=mac,
        vendor=vendor,
        os_guess=os_el.get("name") if os_el is not None else None,
        ports=ports,
    )
