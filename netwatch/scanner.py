"""Runs nmap with a fixed set of approved scan profiles.

Users choose a *profile name*, never raw nmap flags, so the dashboard
cannot be used to launch intrusive scans. Edit PROFILES to tune them.
Output is requested as XML on stdout (``-oX -``) and parsed by parser.py.

Note: MAC/vendor detection and SYN scans need root/administrator rights.
Without them nmap falls back to TCP connect scans, which still work.
"""

from __future__ import annotations

import shutil
import subprocess

from . import config
from .errors import NmapNotFoundError, ScanError

PROFILES: dict[str, dict] = {
    "discovery": {
        "args": ["-sn"],
        "description": "Host discovery only (which IPs are up). No port scan.",
    },
    "quick": {
        "args": ["-T4", "-F"],
        "description": "Top 100 TCP ports.",
    },
    "service": {
        "args": ["-T4", "-sV", "--top-ports", "1000"],
        "description": "Top 1000 TCP ports with service/version detection (slower).",
    },
}


def build_command(target: str, profile: str, nmap_path: str = "nmap") -> list[str]:
    if profile not in PROFILES:
        raise ValueError(f"Unknown profile {profile!r}. Choose one of: {', '.join(PROFILES)}")
    return [nmap_path, *PROFILES[profile]["args"], "-oX", "-", target]


def run_nmap(target: str, profile: str = "quick", timeout: int | None = None) -> str:
    """Run nmap and return its XML output. ``target`` must already be validated."""
    nmap_path = shutil.which("nmap")
    if nmap_path is None:
        raise NmapNotFoundError("nmap is not installed or not on PATH (https://nmap.org/download).")

    cmd = build_command(target, profile, nmap_path)
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout or config.nmap_timeout_seconds(),
            check=False,
        )
    except subprocess.TimeoutExpired:
        raise ScanError(f"nmap timed out scanning {target}.") from None

    if proc.returncode != 0:
        raise ScanError(f"nmap exited with code {proc.returncode}: {proc.stderr.strip()[:500]}")
    return proc.stdout
