# NetWatch Database Schema

SQLite, schema version 1 (`PRAGMA user_version`). The source of truth is `netwatch/schema.sql`.
Tables are created automatically the first time `NetWatch()` is constructed.

```
approved_ranges            scans 1 ──────< scan_hosts >────── 1 devices
  id, cidr, label,           id, target, profile,   id, scan_id, device_id,   id, ip (unique), mac,
  created_at                 nmap_args, status,     status, hostname, mac,    vendor, hostname,
                             started_at,            vendor, os_guess          first_seen, last_seen,
                             finished_at,               │                     last_scan_id → scans
                             hosts_up, open_ports,      1
                             error                      │
                                                        ∧
                                                    scan_ports
                                                      id, scan_host_id, port, protocol, state,
                                                      service, product, version, extra_info
```

## Why it is split this way

- **`devices`** is the de-duplicated **inventory**: one row per IP ever seen up. `first_seen` and `last_seen` give the device timeline, and `last_scan_id` points to its most recent scan.
- **`scan_hosts` / `scan_ports`** are **snapshots**: what each device looked like in each scan. History is never overwritten, which is what makes scan comparison and per-device history possible.
- **`scans.hosts_up` / `scans.open_ports`** are counts cached when the scan completes, so the history list doesn't need joins.
- **`approved_ranges`** is the safety allowlist. `run_scan` refuses anything outside it.

## Rules

- Devices are identified by **IP address** (suitable for a static lab network). MAC and hostname are updated from the newest scan.
- Importing an older scan after a newer one doesn't move `last_seen` backwards.
- Deleting a scan cascades to its snapshots, removes devices that no longer appear in any scan, and recomputes `first_seen`/`last_seen` for the rest.
- Timestamps are ISO-8601 UTC text (`YYYY-MM-DDTHH:MM:SSZ`), which sort correctly as strings.
- The database runs in WAL mode, so the dashboard can read while a background scan writes.

## Handy queries (for the report)

```sql
-- Open ports per host in the latest scan
SELECT d.ip, sp.port, sp.service, sp.product, sp.version
FROM scan_ports sp JOIN scan_hosts sh ON sh.id = sp.scan_host_id JOIN devices d ON d.id = sh.device_id
WHERE sh.scan_id = (SELECT MAX(id) FROM scans WHERE status = 'completed') AND sp.state = 'open';

-- Most common services ever observed
SELECT service, COUNT(*) FROM scan_ports WHERE state = 'open' GROUP BY service ORDER BY 2 DESC;
```

Inspect the file directly with `sqlite3 data/netwatch.db` or "DB Browser for SQLite".
