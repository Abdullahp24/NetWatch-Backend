"""Command-line interface: ``python -m netwatch <command>``.

Useful for testing the backend without the dashboard and for the live demo.
Add ``--json`` to any command for machine-readable output.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .errors import NetWatchError
from .scanner import PROFILES
from .service import NetWatch


def _print_table(rows: list[dict], columns: list[str]) -> None:
    if not rows:
        print("(none)")
        return
    text = [[("" if r.get(c) is None else str(r.get(c))) for c in columns] for r in rows]
    widths = [max(len(c), *(len(t[i]) for t in text)) for i, c in enumerate(columns)]
    print("  ".join(c.upper().ljust(w) for c, w in zip(columns, widths)))
    for t in text:
        print("  ".join(v.ljust(w) for v, w in zip(t, widths)))


def _print_diff(diff: dict | None) -> None:
    if diff is None:
        print("No earlier scan of the same target and profile to compare with.")
        return
    print(f"Changes from scan {diff['old_scan_id']} -> {diff['new_scan_id']}")
    if not diff["has_changes"]:
        print("  No changes.")
    for h in diff["new_hosts"]:
        print(f"  + NEW HOST     {h['ip']} {h['hostname'] or ''} ports={h['open_ports']}")
    for h in diff["missing_hosts"]:
        print(f"  - MISSING HOST {h['ip']} {h['hostname'] or ''}")
    for p in diff["opened_ports"]:
        print(f"  + PORT OPENED  {p['ip']}:{p['port']}/{p['protocol']} {p['service'] or ''}")
    for p in diff["closed_ports"]:
        print(f"  - PORT CLOSED  {p['ip']}:{p['port']}/{p['protocol']} {p['service'] or ''}")
    for c in diff["changed_services"]:
        b, a = c["before"], c["after"]
        print(f"  ~ SERVICE      {c['ip']}:{c['port']}/{c['protocol']} "
              f"{b['product'] or b['service']} {b['version'] or ''} -> {a['product'] or a['service']} {a['version'] or ''}")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="python -m netwatch", description="NetWatch backend CLI")
    _add_common(p, top_level=True)
    sub = p.add_subparsers(dest="command", required=True)

    sub.add_parser("init", help="create the database")
    sub.add_parser("demo", help="load sample data (no nmap needed)")
    sub.add_parser("summary", help="dashboard headline numbers")

    r = sub.add_parser("range", help="manage approved scan ranges")
    rsub = r.add_subparsers(dest="range_command", required=True)
    ra = rsub.add_parser("add")
    ra.add_argument("cidr")
    ra.add_argument("--label")
    rsub.add_parser("list")
    rr = rsub.add_parser("remove")
    rr.add_argument("cidr")

    s = sub.add_parser("scan", help="run nmap against an approved target")
    s.add_argument("target")
    s.add_argument("--profile", choices=list(PROFILES), default="quick")

    i = sub.add_parser("import", help="import an nmap -oX file")
    i.add_argument("xml_file", type=Path)
    i.add_argument("--target")
    i.add_argument("--profile", default="imported")

    ls = sub.add_parser("scans", help="list scan history")
    ls.add_argument("--limit", type=int, default=20)

    sh = sub.add_parser("show", help="show one scan")
    sh.add_argument("scan_id", type=int)

    sub.add_parser("devices", help="device inventory")

    h = sub.add_parser("history", help="history of one IP")
    h.add_argument("ip")

    d = sub.add_parser("diff", help="compare a scan with the previous one (or --against)")
    d.add_argument("scan_id", type=int)
    d.add_argument("--against", type=int, help="older scan id")

    e = sub.add_parser("export", help="export a scan as CSV")
    e.add_argument("scan_id", type=int)
    e.add_argument("-o", "--output", type=Path)
    e.add_argument("--all-states", action="store_true", help="include closed/filtered ports")

    dl = sub.add_parser("delete", help="delete a scan")
    dl.add_argument("scan_id", type=int)

    # Allow --db / --json after the subcommand too (e.g. `scans --json`).
    for action in (sub, rsub):
        for subparser in action.choices.values():
            _add_common(subparser, top_level=False)
    return p


def _add_common(parser: argparse.ArgumentParser, top_level: bool) -> None:
    suffix = "" if top_level else "_sub"
    parser.add_argument("--db", dest="db" + suffix, default=None,
                        help="SQLite file (default: $NETWATCH_DB or data/netwatch.db)")
    parser.add_argument("--json", dest="json" + suffix, action="store_true",
                        help="print JSON instead of tables")


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    args.db = getattr(args, "db_sub", None) or args.db
    args.json = getattr(args, "json_sub", False) or args.json
    try:
        nw = NetWatch(args.db)
        out = _run(nw, args)
    except NetWatchError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.json and out is not None:
        print(json.dumps(out, indent=2))
    return 0


def _run(nw: NetWatch, args: argparse.Namespace):  # noqa: C901 - simple dispatch
    cmd = args.command
    if cmd == "init":
        print(f"Database ready at {nw.db_path}")
        return None
    if cmd == "demo":
        ids = nw.load_demo_data()
        print(f"Loaded demo scans {ids} into {nw.db_path}. Try: python -m netwatch diff {ids[-1]}")
        return None
    if cmd == "summary":
        data = nw.summary()
        if not args.json:
            for k in ("devices", "scans_completed", "scans_failed", "scans_running"):
                print(f"{k:16} {data[k]}")
            latest = data["latest_scan"]
            print(f"{'latest_scan':16} {latest['id']} ({latest['target']}, {latest['started_at']})" if latest else "latest_scan      none")
            _print_table(data["top_services"], ["service", "count"])
        return data
    if cmd == "range":
        if args.range_command == "add":
            data = nw.add_approved_range(args.cidr, args.label)
            if not args.json:
                print(f"Approved {data['cidr']}")
            return data
        if args.range_command == "remove":
            nw.remove_approved_range(args.cidr)
            print(f"Removed {args.cidr}")
            return None
        data = nw.list_approved_ranges()
        if not args.json:
            _print_table(data, ["id", "cidr", "label", "created_at"])
        return data
    if cmd == "scan":
        print(f"Scanning {args.target} with profile '{args.profile}'...", file=sys.stderr)
        scan_id = nw.run_scan(args.target, args.profile)
        scan = nw.get_scan(scan_id)
        if not args.json:
            print(f"Scan {scan_id} completed: {scan['hosts_up']} hosts up, {scan['open_ports']} open ports")
            _print_diff(nw.compare_with_previous(scan_id))
        return scan
    if cmd == "import":
        scan_id = nw.import_nmap_xml(args.xml_file, target=args.target, profile=args.profile)
        if not args.json:
            print(f"Imported as scan {scan_id}")
        return {"scan_id": scan_id}
    if cmd == "scans":
        data = nw.list_scans(limit=args.limit)
        if not args.json:
            _print_table(data, ["id", "target", "profile", "status", "started_at", "hosts_up", "open_ports", "error"])
        return data
    if cmd == "show":
        if args.json:
            return nw.get_scan(args.scan_id)
        _print_table(nw.get_scan_table(args.scan_id),
                     ["ip", "hostname", "vendor", "port", "protocol", "service", "product", "version"])
        return None
    if cmd == "devices":
        data = nw.list_devices()
        if not args.json:
            _print_table(data, ["ip", "hostname", "mac", "vendor", "first_seen", "last_seen", "open_ports", "times_seen"])
        return data
    if cmd == "history":
        data = nw.device_history(args.ip)
        if not args.json:
            rows = [{**h, "open_ports": ", ".join(f"{p['port']}/{p['service'] or '?'}" for p in h["open_ports"])}
                    for h in data]
            _print_table(rows, ["scan_id", "started_at", "profile", "hostname", "open_ports"])
        return data
    if cmd == "diff":
        data = nw.compare_scans(args.against, args.scan_id) if args.against else nw.compare_with_previous(args.scan_id)
        if not args.json:
            _print_diff(data)
        return data
    if cmd == "export":
        text = nw.export_scan_csv(args.scan_id, open_only=not args.all_states)
        if args.output:
            args.output.write_text(text, encoding="utf-8")
            print(f"Wrote {args.output}", file=sys.stderr)
        else:
            sys.stdout.write(text)
        return None
    if cmd == "delete":
        nw.delete_scan(args.scan_id)
        print(f"Deleted scan {args.scan_id}")
        return None
    raise AssertionError(cmd)
