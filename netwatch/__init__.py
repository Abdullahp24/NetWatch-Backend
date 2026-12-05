"""NetWatch backend: scan orchestration, SQLite storage, and scan history.

Quick start::

    from netwatch import NetWatch
    nw = NetWatch()                 # uses $NETWATCH_DB or data/netwatch.db
    nw.load_demo_data()             # sample scans, no nmap needed
    nw.summary()

See docs/INTEGRATION.md for the full API contract.
"""

from .errors import (
    InvalidTargetError,
    NetWatchError,
    NmapNotFoundError,
    NotFoundError,
    ParseError,
    ScanError,
    TargetNotAllowedError,
)
from .models import HostResult, PortResult, ScanResult
from .parser import parse_nmap_xml
from .repository import Repository
from .scanner import PROFILES
from .service import NetWatch

__version__ = "1.0.0"

__all__ = [
    "NetWatch", "Repository", "parse_nmap_xml", "PROFILES",
    "ScanResult", "HostResult", "PortResult",
    "NetWatchError", "InvalidTargetError", "TargetNotAllowedError", "NmapNotFoundError",
    "ScanError", "ParseError", "NotFoundError",
]
