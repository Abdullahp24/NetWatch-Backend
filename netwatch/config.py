"""Runtime configuration, overridable with environment variables.

NETWATCH_DB                     path to the SQLite file   (default: data/netwatch.db)
NETWATCH_MAX_TARGET_ADDRESSES   largest scan allowed      (default: 1024, i.e. a /22)
NETWATCH_NMAP_TIMEOUT           seconds before nmap is killed (default: 900)
"""

from __future__ import annotations

import os
from pathlib import Path


def default_db_path() -> Path:
    return Path(os.environ.get("NETWATCH_DB", "data/netwatch.db"))


def max_target_addresses() -> int:
    return int(os.environ.get("NETWATCH_MAX_TARGET_ADDRESSES", "1024"))


def nmap_timeout_seconds() -> int:
    return int(os.environ.get("NETWATCH_NMAP_TIMEOUT", "900"))
