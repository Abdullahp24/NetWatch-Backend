"""``NetWatch``: the single entry point other team members should use.

    from netwatch import NetWatch
    nw = NetWatch()                       # opens/creates data/netwatch.db
    scan_id = nw.run_scan("192.168.10.0/24", profile="quick")
    nw.get_scan(scan_id); nw.list_devices(); nw.compare_with_previous(scan_id)

It inherits every read/write method from ``Repository`` and adds the
orchestration: validate target -> run nmap -> parse -> store.
"""

from __future__ import annotations

import threading
from importlib import resources
from pathlib import Path
from typing import Callable

from .parser import parse_nmap_xml
from .repository import Repository
from .scanner import PROFILES, build_command, run_nmap
from .targets import validate_target

DEMO_RANGE = "192.168.10.0/24"
DEMO_FILES = ("scan_baseline.xml", "scan_followup.xml")

# A runner takes (target, profile) and returns nmap XML text.
Runner = Callable[[str, str], str]


class NetWatch(Repository):
    def __init__(
        self,
        db_path: str | Path | None = None,
        *,
        runner: Runner = run_nmap,
        max_target_addresses: int | None = None,
    ):
        super().__init__(db_path)
        self._runner = runner
        self._max_target_addresses = max_target_addresses

    @staticmethod
    def scan_profiles() -> dict[str, str]:
        """{profile_name: description} for a dashboard selectbox."""
        return {name: p["description"] for name, p in PROFILES.items()}

    def validate_target(self, target: str) -> str:
        """Normalized target if it may be scanned; raises otherwise."""
        approved = [r["cidr"] for r in self.list_approved_ranges()]
        return validate_target(target, approved, self._max_target_addresses)

    def run_scan(self, target: str, profile: str = "quick", *, background: bool = False) -> int:
        """Validate, scan, parse, and store. Returns the scan id.

        With ``background=True`` it returns immediately while the scan runs
        in a thread; poll ``get_scan(scan_id)["status"]`` until it is
        'completed' or 'failed' (the error text is in ``["error"]``).
        Validation errors are always raised immediately.
        """
        if profile not in PROFILES:
            raise ValueError(f"Unknown profile {profile!r}. Choose one of: {', '.join(PROFILES)}")
        normalized = self.validate_target(target)
        nmap_args = " ".join(build_command(normalized, profile))
        scan_id = self.create_scan(normalized, profile, nmap_args)

        if background:
            threading.Thread(
                target=self._execute, args=(scan_id, normalized, profile, False),
                name=f"netwatch-scan-{scan_id}", daemon=True,
            ).start()
        else:
            self._execute(scan_id, normalized, profile, True)
        return scan_id

    def _execute(self, scan_id: int, target: str, profile: str, reraise: bool) -> None:
        try:
            xml = self._runner(target, profile)
            result = parse_nmap_xml(xml, target=target, profile=profile)
            self.complete_scan(scan_id, result)
        except Exception as exc:  # record every failure on the scan row
            self.fail_scan(scan_id, f"{type(exc).__name__}: {exc}")
            if reraise:
                raise

    def import_nmap_xml(
        self,
        source: str | bytes | Path,
        *,
        target: str | None = None,
        profile: str = "imported",
    ) -> int:
        """Store an existing nmap ``-oX`` file/string (e.g. from a manual scan)."""
        return self.save_scan(parse_nmap_xml(source, target=target, profile=profile))

    def load_demo_data(self) -> list[int]:
        """Add the demo approved range and two sample scans showing changes."""
        self.add_approved_range(DEMO_RANGE, "Demo lab network (sample data)")
        ids = []
        for name in DEMO_FILES:
            xml = resources.files("netwatch").joinpath("sample_data", name).read_text(encoding="utf-8")
            ids.append(self.import_nmap_xml(xml, target=DEMO_RANGE, profile="service"))
        return ids
