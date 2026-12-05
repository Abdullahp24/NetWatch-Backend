# NetWatch Backend — Integration Guide

Owner: **Muhammad Abdullah Khan (24P-0735)**: Python backend, SQLite schema, scan-history storage and retrieval.

This guide covers how each team member connects their part to the backend. Everything goes through one class:

```python
from netwatch import NetWatch, NetWatchError
nw = NetWatch()            # opens/creates data/netwatch.db (override with NETWATCH_DB or NetWatch("path.db"))
```

The backend uses only the Python standard library (3.10+), so `pip install` isn't needed to use it.

---

## 1. How the system fits together

```
 Dashboard (Wasi) ──calls──▶ NetWatch API (Abdullah) ──▶ SQLite (data/netwatch.db)
                                  │
                 validate target ─┤ (approved ranges only)
                                  ▼
                  run_nmap (scanner.py, profiles tuned by Ayan)
                                  │  nmap -oX XML
                                  ▼
                  parse_nmap_xml (parser.py, owned/extended by Bilal)
                                  │  ScanResult (models.py), the data contract
                                  ▼
                  save → scans / devices / scan_hosts / scan_ports
```

---

## 2. For the Dashboard (Wasi Kamal)

All read methods return **plain dicts/lists**, so `pd.DataFrame(result)` works directly.
Catch `NetWatchError` and show `st.error(str(exc))`: the error messages are written for end users.
A full working example is in `examples/streamlit_dashboard_example.py`.

Run `python -m netwatch demo` once to load sample data (two scans with changes) so you can build the UI before any real scanning.

| Method | Returns | Use for |
|---|---|---|
| `summary()` | `dict` (below) | Home page metrics |
| `list_scans(limit=50, offset=0, target=None, status=None)` | `list[dict]` scan rows, newest first | Scan history table |
| `get_scan(scan_id)` | scan `dict` + nested `hosts[].ports[]` | Scan detail page |
| `get_scan_table(scan_id, open_only=True)` | flat `list[dict]` (one row per port) | Hosts/ports table |
| `export_scan_csv(scan_id, open_only=True)` | CSV `str` | `st.download_button` |
| `compare_with_previous(scan_id)` | diff `dict` or `None` | "What changed" view |
| `compare_scans(old_id, new_id)` | diff `dict` | Compare any two scans |
| `list_devices()` | `list[dict]`, sorted by IP | Inventory page |
| `get_device(ip)` / `device_history(ip)` | `dict` / `list[dict]` | Device drill-down |
| `latest_scan_id(target=None)` | `int` or `None` | Default selection |
| `list_approved_ranges()` | `list[dict]` | Show allowed ranges |
| `scan_profiles()` | `{name: description}` | Profile selectbox |
| `run_scan(target, profile="quick", background=False)` | `scan_id` | "Run scan" button |
| `import_nmap_xml(path_or_text, target=None, profile="imported")` | `scan_id` | File upload of an nmap XML |
| `delete_scan(scan_id)` | `None` | Admin cleanup |

### Return shapes

**Scan row** (`list_scans`, `get_scan`, `summary()["latest_scan"]`)
```python
{"id": 2, "target": "192.168.10.0/24", "profile": "service",
 "nmap_args": "nmap -T4 -sV --top-ports 1000 -oX - 192.168.10.0/24",
 "status": "completed",            # running | completed | failed
 "started_at": "2026-11-27T08:00:00Z", "finished_at": "2026-11-27T08:02:00Z",
 "hosts_up": 3, "open_ports": 8, "error": None}
```

**`get_scan(id)`** = scan row plus
```python
"hosts": [{"ip": "192.168.10.10", "status": "up", "hostname": "ubuntu-server.lab.local",
           "mac": "08:00:27:AA:BB:10", "vendor": "Oracle VirtualBox virtual NIC", "os_guess": None,
           "ports": [{"port": 22, "protocol": "tcp", "state": "open", "service": "ssh",
                      "product": "OpenSSH", "version": "8.9p1 Ubuntu 3ubuntu0.6",
                      "extra_info": "Ubuntu Linux; protocol 2.0"}, ...]}, ...]
```

**`get_scan_table(id)`** row: `scan_id, ip, hostname, mac, vendor, os_guess, port, protocol, state, service, product, version, extra_info`. A host with no open ports appears once with `port=None`.

**`list_devices()`** row
```python
{"id": 2, "ip": "192.168.10.10", "mac": "...", "vendor": "...", "hostname": "...",
 "first_seen": "2026-11-26T08:02:00Z", "last_seen": "2026-11-27T08:02:00Z",
 "last_scan_id": 2, "open_ports": 3,   # open ports in the device's latest scan
 "times_seen": 2}
```

**`device_history(ip)`** item
```python
{"scan_id": 2, "target": "192.168.10.0/24", "profile": "service", "started_at": "...",
 "hostname": "...", "mac": "...", "os_guess": None,
 "open_ports": [{"port": 22, "protocol": "tcp", "service": "ssh", "product": "OpenSSH", "version": "..."}]}
```

**`summary()`**
```python
{"devices": 4, "scans_completed": 2, "scans_failed": 0, "scans_running": 0,
 "latest_scan": {...scan row...} | None,
 "top_services": [{"service": "http", "count": 3}, {"service": "ssh", "count": 2}, ...]}
```

**Diff** (`compare_with_previous`, `compare_scans`)
```python
{"old_scan_id": 1, "new_scan_id": 2, "has_changes": True,
 "new_hosts":     [{"ip", "hostname", "mac", "vendor", "open_ports": [80, 631, 9100]}],
 "missing_hosts": [{"ip", "hostname", "mac", "vendor", "open_ports": [...]}],
 "opened_ports":  [{"ip", "port", "protocol", "service", "product", "version"}],
 "closed_ports":  [{"ip", "port", "protocol", "service", "product", "version"}],
 "changed_services": [{"ip", "port", "protocol",
                       "before": {"service", "product", "version"},
                       "after":  {"service", "product", "version"}}]}
```
`opened_ports`/`closed_ports` only cover hosts present in **both** scans. Ports on brand-new hosts are listed inside `new_hosts`.
"Previous" means the last completed scan with the **same target and profile**, so a discovery-only scan is never compared with a service scan.

### Long scans in Streamlit
`run_scan(...)` blocks until nmap finishes (wrap it in `st.spinner`). For a non-blocking UI:
```python
scan_id = nw.run_scan(target, profile, background=True)   # returns immediately
status = nw.get_scan(scan_id)["status"]                    # poll: running → completed / failed
```

### Timestamps
All timestamps are ISO-8601 UTC strings (`2026-11-27T08:00:00Z`). Use `pd.to_datetime(df["started_at"])` to convert them.

---

## 3. For Parsing / Service Identification / Change Analysis (Muhammad Bilal)

The **data contract** is `netwatch/models.py`. Any parser just has to produce a `ScanResult`:

```python
from netwatch import NetWatch, ScanResult, HostResult, PortResult

result = ScanResult(
    target="192.168.10.0/24", profile="service", nmap_args="nmap ...",
    started_at="2026-11-27T08:00:00Z", finished_at="2026-11-27T08:02:00Z",
    hosts=[HostResult(ip="192.168.10.10", status="up", hostname="srv", mac="08:00:27:AA:BB:10",
                      vendor="...", os_guess=None,
                      ports=[PortResult(port=22, protocol="tcp", state="open",
                                        service="ssh", product="OpenSSH", version="8.9p1")])])
scan_id = NetWatch().save_scan(result)
```

- Constructors validate and normalize: IPs must be valid, ports 0–65535, protocol tcp/udp/sctp/ip, and MACs are upper-cased. Bad data raises `ValueError` before reaching the DB.
- Only hosts with `status="up"` are stored. Duplicate IPs in one result are ignored after the first.
- `netwatch/parser.py` (`parse_nmap_xml`) is a working **reference parser**. Extend it in place for extra normalization (service-name mapping, confidence values, etc.); `run_scan` and `import_nmap_xml` will pick it up automatically.
- `netwatch/changes.py` (`diff_snapshots(old, new)`) is the comparison logic. It is pure Python over `get_scan()` dicts with no DB access, so you can add rules there (risky-port flags, etc.) and test it in isolation. Keep the existing keys so the dashboard doesn't break; add new keys rather than renaming.

---

## 4. For Nmap Scanning / Wireshark (Ayan Shibli)

- Scan options live in `PROFILES` in `netwatch/scanner.py` (`discovery` = `-sn`, `quick` = `-T4 -F`, `service` = `-T4 -sV --top-ports 1000`). Tune or add profiles there; the dashboard reads them automatically through `scan_profiles()`.
- Users pick a **profile name**, never raw flags. Targets must be an IP/CIDR inside an approved range, and at most 1024 addresses (`NETWATCH_MAX_TARGET_ADDRESSES`).
- Manual scans can be stored too: `nmap -sV -oX scan.xml 192.168.10.0/24`, then `python -m netwatch import scan.xml --target 192.168.10.0/24`.
- To capture traffic for the Wireshark demo, start a capture on the lab interface, then run `python -m netwatch scan <target> --profile quick`.
- MAC/vendor detection and SYN scans need root/administrator rights (`sudo -E python -m netwatch scan ...`).

---

## 5. For Integration (Danial Hassan)

1. `python -m netwatch range add <instructor-approved CIDR> --label "CN Lab"`. Nothing can be scanned until a range is approved.
2. `python -m netwatch scan <target> --profile service` runs the scan and prints the changes since the last scan.
3. `streamlit run <dashboard file>` (the dashboard imports `netwatch`).
4. Run the tests with `python -m unittest discover -s tests -v`.

Configuration (environment variables): `NETWATCH_DB` (DB path), `NETWATCH_MAX_TARGET_ADDRESSES` (default 1024), `NETWATCH_NMAP_TIMEOUT` (seconds, default 900).

### Errors (all subclass `NetWatchError`)
| Exception | When |
|---|---|
| `InvalidTargetError` | Target isn't an IP/CIDR, or is too large |
| `TargetNotAllowedError` | Target is outside approved ranges, or no ranges are configured |
| `NmapNotFoundError` | nmap isn't installed |
| `ScanError` | nmap failed or timed out (the scan row is marked `failed` with the error text) |
| `ParseError` | XML is malformed or truncated |
| `NotFoundError` | Unknown scan id, IP, or range |

An unknown profile name raises a plain `ValueError`.
