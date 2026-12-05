"""Storage and retrieval of scan history (the SQLite data-access layer).

All read methods return plain ``dict`` / ``list[dict]`` values, so the
dashboard can do ``pd.DataFrame(nw.list_scans())`` directly.
"""

from __future__ import annotations

import csv
import io
import ipaddress
import sqlite3
from pathlib import Path

from . import config
from .changes import diff_snapshots
from .db import init_db, transaction
from .errors import NetWatchError, NotFoundError
from .models import ScanResult, utc_now
from .targets import format_network, ip_sort_key, normalize_target, parse_target

PORT_TABLE_COLUMNS = [
    "scan_id", "ip", "hostname", "mac", "vendor", "os_guess",
    "port", "protocol", "state", "service", "product", "version", "extra_info",
]


class Repository:
    def __init__(self, db_path: str | Path | None = None):
        self.db_path = Path(db_path) if db_path is not None else config.default_db_path()
        init_db(self.db_path)

    # ------------------------------------------------------------------
    # Approved ranges
    # ------------------------------------------------------------------
    def add_approved_range(self, cidr: str, label: str | None = None) -> dict:
        normalized = format_network(parse_target(cidr))
        with transaction(self.db_path) as conn:
            conn.execute(
                "INSERT INTO approved_ranges (cidr, label, created_at) VALUES (?, ?, ?) "
                "ON CONFLICT (cidr) DO UPDATE SET label = COALESCE(excluded.label, label)",
                (normalized, label, utc_now()),
            )
            row = conn.execute("SELECT * FROM approved_ranges WHERE cidr = ?", (normalized,)).fetchone()
        return dict(row)

    def list_approved_ranges(self) -> list[dict]:
        with transaction(self.db_path) as conn:
            rows = conn.execute("SELECT * FROM approved_ranges ORDER BY id").fetchall()
        return [dict(r) for r in rows]

    def remove_approved_range(self, cidr: str) -> None:
        normalized = format_network(parse_target(cidr))
        with transaction(self.db_path) as conn:
            cur = conn.execute("DELETE FROM approved_ranges WHERE cidr = ?", (normalized,))
        if cur.rowcount == 0:
            raise NotFoundError(f"Approved range {normalized} not found.")

    # ------------------------------------------------------------------
    # Writing scans
    # ------------------------------------------------------------------
    def create_scan(self, target: str, profile: str, nmap_args: str | None = None) -> int:
        """Register a scan as 'running' and return its id."""
        with transaction(self.db_path) as conn:
            return self._insert_scan(conn, normalize_target(target), profile, nmap_args, utc_now())

    def complete_scan(self, scan_id: int, result: ScanResult) -> None:
        """Store the results of a scan created with ``create_scan``."""
        with transaction(self.db_path) as conn:
            row = conn.execute("SELECT status FROM scans WHERE id = ?", (scan_id,)).fetchone()
            if row is None:
                raise NotFoundError(f"Scan {scan_id} not found.")
            if row["status"] == "completed":
                raise NetWatchError(f"Scan {scan_id} is already completed.")
            self._store_result(conn, scan_id, result)

    def fail_scan(self, scan_id: int, error: str) -> None:
        with transaction(self.db_path) as conn:
            conn.execute(
                "UPDATE scans SET status = 'failed', error = ?, finished_at = ? WHERE id = ?",
                (error[:2000], utc_now(), scan_id),
            )

    def save_scan(self, result: ScanResult) -> int:
        """Store a finished ``ScanResult`` in one step and return the new scan id."""
        with transaction(self.db_path) as conn:
            scan_id = self._insert_scan(
                conn, normalize_target(result.target), result.profile, result.nmap_args, result.started_at
            )
            self._store_result(conn, scan_id, result)
        return scan_id

    def delete_scan(self, scan_id: int) -> None:
        with transaction(self.db_path) as conn:
            cur = conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
            # Remove devices that no longer appear in any scan, and recompute
            # first/last seen for the rest from the scans that remain.
            conn.execute("DELETE FROM devices WHERE id NOT IN (SELECT device_id FROM scan_hosts)")
            conn.execute(
                """
                UPDATE devices SET
                    first_seen = (SELECT MIN(COALESCE(s.finished_at, s.started_at)) FROM scan_hosts sh
                                  JOIN scans s ON s.id = sh.scan_id WHERE sh.device_id = devices.id),
                    last_seen = (SELECT MAX(COALESCE(s.finished_at, s.started_at)) FROM scan_hosts sh
                                 JOIN scans s ON s.id = sh.scan_id WHERE sh.device_id = devices.id),
                    last_scan_id = (SELECT s.id FROM scan_hosts sh JOIN scans s ON s.id = sh.scan_id
                                    WHERE sh.device_id = devices.id
                                    ORDER BY COALESCE(s.finished_at, s.started_at) DESC, s.id DESC LIMIT 1)
                """
            )
        if cur.rowcount == 0:
            raise NotFoundError(f"Scan {scan_id} not found.")

    @staticmethod
    def _insert_scan(conn: sqlite3.Connection, target: str, profile: str, nmap_args: str | None, started_at: str) -> int:
        cur = conn.execute(
            "INSERT INTO scans (target, profile, nmap_args, status, started_at) VALUES (?, ?, ?, 'running', ?)",
            (target, profile, nmap_args, started_at),
        )
        return cur.lastrowid

    @staticmethod
    def _store_result(conn: sqlite3.Connection, scan_id: int, result: ScanResult) -> None:
        observed_at = result.finished_at or result.started_at
        hosts_up = open_ports = 0
        seen_ips: set[str] = set()

        for host in result.hosts:
            # Only live hosts go into the inventory; duplicates are ignored.
            if host.status != "up" or host.ip in seen_ips:
                continue
            seen_ips.add(host.ip)

            conn.execute(
                """
                INSERT INTO devices (ip, mac, vendor, hostname, first_seen, last_seen, last_scan_id)
                VALUES (:ip, :mac, :vendor, :hostname, :seen, :seen, :scan_id)
                ON CONFLICT (ip) DO UPDATE SET
                    mac          = CASE WHEN excluded.last_seen >= devices.last_seen
                                        THEN COALESCE(excluded.mac, devices.mac) ELSE COALESCE(devices.mac, excluded.mac) END,
                    vendor       = CASE WHEN excluded.last_seen >= devices.last_seen
                                        THEN COALESCE(excluded.vendor, devices.vendor) ELSE COALESCE(devices.vendor, excluded.vendor) END,
                    hostname     = CASE WHEN excluded.last_seen >= devices.last_seen
                                        THEN COALESCE(excluded.hostname, devices.hostname) ELSE COALESCE(devices.hostname, excluded.hostname) END,
                    last_scan_id = CASE WHEN excluded.last_seen >= devices.last_seen
                                        THEN excluded.last_scan_id ELSE devices.last_scan_id END,
                    first_seen   = MIN(devices.first_seen, excluded.first_seen),
                    last_seen    = MAX(devices.last_seen, excluded.last_seen)
                """,
                {"ip": host.ip, "mac": host.mac, "vendor": host.vendor, "hostname": host.hostname,
                 "seen": observed_at, "scan_id": scan_id},
            )
            device_id = conn.execute("SELECT id FROM devices WHERE ip = ?", (host.ip,)).fetchone()["id"]

            scan_host_id = conn.execute(
                "INSERT INTO scan_hosts (scan_id, device_id, status, hostname, mac, vendor, os_guess) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (scan_id, device_id, host.status, host.hostname, host.mac, host.vendor, host.os_guess),
            ).lastrowid
            conn.executemany(
                "INSERT OR REPLACE INTO scan_ports "
                "(scan_host_id, port, protocol, state, service, product, version, extra_info) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                [(scan_host_id, p.port, p.protocol, p.state, p.service, p.product, p.version, p.extra_info)
                 for p in host.ports],
            )
            hosts_up += 1
            open_ports += len({(p.port, p.protocol) for p in host.open_ports})

        conn.execute(
            """
            UPDATE scans SET status = 'completed', error = NULL,
                   started_at = ?, finished_at = ?, hosts_up = ?, open_ports = ?,
                   nmap_args = COALESCE(?, nmap_args)
            WHERE id = ?
            """,
            (result.started_at, result.finished_at or utc_now(), hosts_up, open_ports, result.nmap_args, scan_id),
        )

    # ------------------------------------------------------------------
    # Reading scans
    # ------------------------------------------------------------------
    def list_scans(
        self,
        limit: int = 50,
        offset: int = 0,
        target: str | None = None,
        status: str | None = None,
    ) -> list[dict]:
        """Scan history, newest first."""
        sql, params = "SELECT * FROM scans WHERE 1=1", []
        if target:
            sql += " AND target = ?"
            params.append(normalize_target(target))
        if status:
            sql += " AND status = ?"
            params.append(status)
        sql += " ORDER BY started_at DESC, id DESC LIMIT ? OFFSET ?"
        params += [limit, offset]
        with transaction(self.db_path) as conn:
            return [dict(r) for r in conn.execute(sql, params).fetchall()]

    def get_scan(self, scan_id: int) -> dict:
        """One scan with nested hosts and their ports."""
        with transaction(self.db_path) as conn:
            scan = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
            if scan is None:
                raise NotFoundError(f"Scan {scan_id} not found.")
            hosts = conn.execute(
                "SELECT sh.id AS scan_host_id, d.ip, sh.status, sh.hostname, sh.mac, sh.vendor, sh.os_guess "
                "FROM scan_hosts sh JOIN devices d ON d.id = sh.device_id WHERE sh.scan_id = ?",
                (scan_id,),
            ).fetchall()
            ports = conn.execute(
                "SELECT sp.* FROM scan_ports sp JOIN scan_hosts sh ON sh.id = sp.scan_host_id "
                "WHERE sh.scan_id = ? ORDER BY sp.port, sp.protocol",
                (scan_id,),
            ).fetchall()

        ports_by_host: dict[int, list[dict]] = {}
        for p in ports:
            d = dict(p)
            ports_by_host.setdefault(d.pop("scan_host_id"), []).append(d)
            d.pop("id")

        result = dict(scan)
        result["hosts"] = []
        for h in sorted(hosts, key=lambda r: ip_sort_key(r["ip"])):
            host = dict(h)
            host["ports"] = ports_by_host.get(host.pop("scan_host_id"), [])
            result["hosts"].append(host)
        return result

    def get_scan_table(self, scan_id: int, open_only: bool = True) -> list[dict]:
        """Flat rows (one per port; hosts with no ports get one row with port=None).

        Ideal for ``st.dataframe(pd.DataFrame(rows))`` and CSV export.
        """
        scan = self.get_scan(scan_id)
        rows = []
        for host in scan["hosts"]:
            base = {"scan_id": scan_id, **{k: host[k] for k in ("ip", "hostname", "mac", "vendor", "os_guess")}}
            ports = [p for p in host["ports"] if not open_only or p["state"] == "open"]
            if not ports:
                rows.append({**base, **{c: None for c in PORT_TABLE_COLUMNS[6:]}})
            for p in ports:
                rows.append({**base, **{c: p[c] for c in PORT_TABLE_COLUMNS[6:]}})
        return rows

    def export_scan_csv(self, scan_id: int, open_only: bool = True) -> str:
        """CSV text, ready for ``st.download_button(data=...)``."""
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=PORT_TABLE_COLUMNS)
        writer.writeheader()
        writer.writerows(self.get_scan_table(scan_id, open_only=open_only))
        return buf.getvalue()

    def latest_scan_id(self, target: str | None = None) -> int | None:
        """Most recent completed scan (optionally for one target)."""
        scans = self.list_scans(limit=1, target=target, status="completed")
        return scans[0]["id"] if scans else None

    def previous_scan_id(self, scan_id: int) -> int | None:
        """The completed scan just before ``scan_id`` with the same target and profile."""
        with transaction(self.db_path) as conn:
            cur = conn.execute("SELECT target, profile, started_at FROM scans WHERE id = ?", (scan_id,)).fetchone()
            if cur is None:
                raise NotFoundError(f"Scan {scan_id} not found.")
            row = conn.execute(
                "SELECT id FROM scans WHERE target = ? AND profile = ? AND status = 'completed' "
                "AND id != ? AND (started_at < ? OR (started_at = ? AND id < ?)) "
                "ORDER BY started_at DESC, id DESC LIMIT 1",
                (cur["target"], cur["profile"], scan_id, cur["started_at"], cur["started_at"], scan_id),
            ).fetchone()
        return row["id"] if row else None

    # ------------------------------------------------------------------
    # Comparison
    # ------------------------------------------------------------------
    def compare_scans(self, old_scan_id: int, new_scan_id: int) -> dict:
        return diff_snapshots(self.get_scan(old_scan_id), self.get_scan(new_scan_id))

    def compare_with_previous(self, scan_id: int) -> dict | None:
        """Changes since the previous comparable scan, or None if there is none."""
        prev = self.previous_scan_id(scan_id)
        return None if prev is None else self.compare_scans(prev, scan_id)

    # ------------------------------------------------------------------
    # Devices / inventory
    # ------------------------------------------------------------------
    def list_devices(self) -> list[dict]:
        """Every device ever seen, with open-port count from its latest scan."""
        with transaction(self.db_path) as conn:
            rows = conn.execute(
                """
                SELECT d.*,
                       (SELECT COUNT(*) FROM scan_ports sp
                          JOIN scan_hosts sh ON sh.id = sp.scan_host_id
                         WHERE sh.device_id = d.id AND sh.scan_id = d.last_scan_id
                           AND sp.state = 'open') AS open_ports,
                       (SELECT COUNT(*) FROM scan_hosts sh WHERE sh.device_id = d.id) AS times_seen
                FROM devices d
                """
            ).fetchall()
        return sorted((dict(r) for r in rows), key=lambda r: ip_sort_key(r["ip"]))

    def get_device(self, ip: str) -> dict:
        ip = str(ipaddress.ip_address(ip.strip()))
        for device in self.list_devices():
            if device["ip"] == ip:
                return device
        raise NotFoundError(f"Device {ip} has never been seen.")

    def device_history(self, ip: str) -> list[dict]:
        """Every scan in which ``ip`` was up, newest first, with its open ports."""
        device = self.get_device(ip)
        with transaction(self.db_path) as conn:
            rows = conn.execute(
                """
                SELECT s.id AS scan_id, s.target, s.profile, s.started_at,
                       sh.id AS scan_host_id, sh.hostname, sh.mac, sh.os_guess
                FROM scan_hosts sh JOIN scans s ON s.id = sh.scan_id
                WHERE sh.device_id = ? ORDER BY s.started_at DESC, s.id DESC
                """,
                (device["id"],),
            ).fetchall()
            history = []
            for r in rows:
                entry = dict(r)
                ports = conn.execute(
                    "SELECT port, protocol, service, product, version FROM scan_ports "
                    "WHERE scan_host_id = ? AND state = 'open' ORDER BY port",
                    (entry.pop("scan_host_id"),),
                ).fetchall()
                entry["open_ports"] = [dict(p) for p in ports]
                history.append(entry)
        return history

    # ------------------------------------------------------------------
    # Dashboard summary
    # ------------------------------------------------------------------
    def summary(self) -> dict:
        """Headline numbers for the dashboard home page."""
        latest_id = self.latest_scan_id()
        with transaction(self.db_path) as conn:
            counts = conn.execute(
                "SELECT (SELECT COUNT(*) FROM devices) AS devices, "
                "(SELECT COUNT(*) FROM scans WHERE status = 'completed') AS scans_completed, "
                "(SELECT COUNT(*) FROM scans WHERE status = 'failed') AS scans_failed, "
                "(SELECT COUNT(*) FROM scans WHERE status = 'running') AS scans_running"
            ).fetchone()
            latest = conn.execute("SELECT * FROM scans WHERE id = ?", (latest_id,)).fetchone()
            services = conn.execute(
                "SELECT COALESCE(sp.service, 'unknown') AS service, COUNT(*) AS count "
                "FROM scan_ports sp JOIN scan_hosts sh ON sh.id = sp.scan_host_id "
                "WHERE sh.scan_id = ? AND sp.state = 'open' "
                "GROUP BY 1 ORDER BY count DESC, service LIMIT 10",
                (latest_id,),
            ).fetchall()
        return {
            **dict(counts),
            "latest_scan": dict(latest) if latest else None,
            "top_services": [dict(s) for s in services],
        }
