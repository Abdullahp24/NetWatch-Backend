# NetWatch: Backend & Storage

Python backend, SQLite schema, and scan-history storage/retrieval for **NetWatch**, the Network Intelligence and Security Auditing Platform. 

> **Course:** Computer Networks Lab  
> **Project:** Network Intelligence and Security Auditing Platform  
> **Student:** Muhammad Abdullah Khan (24P-0735)  
> **Team:** Muhammad Abdullah Khan, Danial Hassan, Muhammad Ali, Ayan Shibli, Muhammad Bilal, Wasi Kamal  

---

## Table of Contents
- [Features](#what-this-module-provides)
- [Tech Stack](#tech-stack)
- [Quick Start](#quick-start)
- [Using it from Python / Streamlit](#using-it-from-python--streamlit)
- [Project Layout](#layout)
- [Testing](#tests)
- [Safety](#safety)
- [GitHub Repository](#github-repository)

---

## What this module provides

- **Scan orchestration**: validates the target against instructor-approved ranges, runs nmap with fixed safe profiles, parses the XML, and stores it (`NetWatch.run_scan`).
- **SQLite storage**: scans, de-duplicated device inventory, and per-scan host/port snapshots ([schema](docs/DATABASE.md)).
- **Retrieval API** for the dashboard: scan history, scan details, inventory, per-device history, summary metrics, and CSV export.
- **Scan comparison**: new or missing hosts, opened or closed ports, and changed services.
- **CLI** (`python -m netwatch ...`) for testing and the live demo.
- **Sample data** so the dashboard can be built without nmap or network access.

## Tech Stack

- **Python 3.10+** (Standard library only - no pip dependencies for the backend)
- **SQLite** (Database)
- **Nmap** (Network scanning)
- **Streamlit & Pandas** (Dashboard integration)


## Quick start

```bash
python -m netwatch demo                 # load 2 sample scans (no nmap needed)
python -m netwatch summary
python -m netwatch scans
python -m netwatch devices
python -m netwatch diff 2               # what changed between the scans
python -m netwatch show 2
python -m netwatch history 192.168.10.10
python -m netwatch export 2 -o scan2.csv
```

Real scans on the lab network:

```bash
python -m netwatch range add 192.168.10.0/24 --label "CN Lab (instructor approved)"
python -m netwatch scan 192.168.10.0/24 --profile discovery   # or quick / service
python -m netwatch import manual_scan.xml --target 192.168.10.0/24   # store an existing nmap -oX file
```

Add `--json` to any command for JSON output, or `--db path.db` to use another database file.

## Using it from Python / Streamlit

```python
from netwatch import NetWatch, NetWatchError
import pandas as pd

nw = NetWatch()
df = pd.DataFrame(nw.list_scans())
scan_id = nw.run_scan("192.168.10.0/24", profile="quick")
changes = nw.compare_with_previous(scan_id)
```

**Team members: read [docs/INTEGRATION.md](docs/INTEGRATION.md).** It has the full API, return shapes, and a section for each role. A working Streamlit wiring example is in [`examples/streamlit_dashboard_example.py`](examples/streamlit_dashboard_example.py) (`pip install streamlit pandas`).

## Layout

```
netwatch/
  service.py      NetWatch: the main entry point (orchestration + everything below)
  repository.py   storage and retrieval (all SQL lives here)
  schema.sql      database schema
  db.py           connections, transactions, init
  models.py       ScanResult / HostResult / PortResult: the data contract
  parser.py       nmap XML → ScanResult (reference parser)
  scanner.py      nmap runner + scan PROFILES
  targets.py      target validation against approved ranges
  changes.py      scan-to-scan diff
  cli.py          command-line interface
  sample_data/    two demo nmap XML scans
tests/            unit tests (stdlib unittest)
docs/             INTEGRATION.md, DATABASE.md
examples/         Streamlit integration example
```

## Tests

```bash
python -m unittest discover -s tests -v
```

## Safety

Scans run only against CIDRs in `approved_ranges` (none by default). The size limit is 1024 addresses. Users choose a predefined profile rather than raw nmap flags, and hostnames, nmap range syntax, and option-like input are rejected. This is an inventory and exposure-auditing tool, not a penetration-testing tool.


---

## 🔗 GitHub Repository
**Repository URL:** [https://github.com/Abdullahp24/NetWatch-Backend](https://github.com/Abdullahp24/NetWatch-Backend)

---
