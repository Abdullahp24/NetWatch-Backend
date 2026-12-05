"""Backend tests. Run with:  python -m unittest discover -s tests -v"""

from __future__ import annotations

import csv
import io
import tempfile
import time
import unittest
from importlib import resources
from pathlib import Path

from netwatch import (
    HostResult,
    InvalidTargetError,
    NetWatch,
    NotFoundError,
    ParseError,
    PortResult,
    ScanError,
    ScanResult,
    TargetNotAllowedError,
    parse_nmap_xml,
)
from netwatch.targets import validate_target

SAMPLES = resources.files("netwatch").joinpath("sample_data")
BASELINE = SAMPLES.joinpath("scan_baseline.xml").read_text(encoding="utf-8")
FOLLOWUP = SAMPLES.joinpath("scan_followup.xml").read_text(encoding="utf-8")
RANGE = "192.168.10.0/24"


class TempDbCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db = Path(self._tmp.name) / "test.db"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def make(self, runner=None) -> NetWatch:
        nw = NetWatch(self.db, runner=runner or (lambda t, p: BASELINE))
        nw.add_approved_range(RANGE, "test lab")
        return nw


class TargetValidationTests(unittest.TestCase):
    def test_accepts_and_normalizes(self):
        self.assertEqual(validate_target("192.168.10.77/24", [RANGE]), RANGE)
        self.assertEqual(validate_target(" 192.168.10.5 ", [RANGE]), "192.168.10.5")
        self.assertEqual(validate_target("192.168.10.128/25", [RANGE]), "192.168.10.128/25")

    def test_rejects_outside_range(self):
        for t in ("8.8.8.8", "192.168.11.1", "192.168.0.0/16"):
            with self.assertRaises(TargetNotAllowedError):
                validate_target(t, [RANGE])

    def test_rejects_garbage_and_option_injection(self):
        for t in ("", "example.com", "192.168.10.1-50", "-oN /tmp/x", "192.168.10.0/24 -sU"):
            with self.assertRaises(InvalidTargetError):
                validate_target(t, [RANGE])

    def test_requires_approved_ranges(self):
        with self.assertRaises(TargetNotAllowedError):
            validate_target("192.168.10.1", [])

    def test_size_limit(self):
        with self.assertRaises(InvalidTargetError):
            validate_target("10.0.0.0/16", ["10.0.0.0/8"], max_addresses=1024)


class ParserTests(unittest.TestCase):
    def test_parses_sample(self):
        r = parse_nmap_xml(BASELINE, profile="service")
        self.assertEqual(r.target, RANGE)  # derived from nmap args
        self.assertEqual(r.started_at, "2026-11-26T08:00:00Z")
        self.assertEqual(r.finished_at, "2026-11-26T08:02:00Z")
        self.assertEqual([h.ip for h in r.hosts], ["192.168.10.1", "192.168.10.10", "192.168.10.25"])
        gw = r.hosts[0]
        self.assertEqual((gw.mac, gw.vendor, gw.hostname, gw.os_guess),
                         ("00:1A:2B:3C:4D:01", "Cisco Systems", "gateway.lab.local", "Cisco IOS 15.X"))
        ssh = gw.ports[0]
        self.assertEqual((ssh.port, ssh.protocol, ssh.state, ssh.service, ssh.product, ssh.version),
                         (22, "tcp", "open", "ssh", "Cisco SSH", "1.25"))

    def test_parses_file_path(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "scan.xml"
            path.write_text(BASELINE, encoding="utf-8")
            self.assertEqual(len(parse_nmap_xml(path).hosts), 3)

    def test_bad_input(self):
        with self.assertRaises(ParseError):
            parse_nmap_xml("<nmaprun><host>")  # truncated
        with self.assertRaises(ParseError):
            parse_nmap_xml("<other/>")
        with self.assertRaises(ParseError):
            parse_nmap_xml("/no/such/file.xml")


class ModelTests(unittest.TestCase):
    def test_validation(self):
        with self.assertRaises(ValueError):
            HostResult(ip="999.1.1.1")
        with self.assertRaises(ValueError):
            PortResult(port=70000)
        with self.assertRaises(ValueError):
            PortResult(port=80, protocol="xyz")
        self.assertEqual(HostResult(ip="10.0.0.1", mac="aa:bb:cc:dd:ee:ff").mac, "AA:BB:CC:DD:EE:FF")


class StorageTests(TempDbCase):
    def test_save_and_get_scan(self):
        nw = self.make()
        scan_id = nw.import_nmap_xml(BASELINE, target=RANGE, profile="service")
        scan = nw.get_scan(scan_id)
        self.assertEqual(scan["status"], "completed")
        self.assertEqual(scan["hosts_up"], 3)
        self.assertEqual(scan["open_ports"], 8)
        self.assertEqual(len(scan["hosts"][1]["ports"]), 2)

    def test_devices_inventory_tracks_first_and_last_seen(self):
        nw = self.make()
        nw.load_demo_data()
        devices = {d["ip"]: d for d in nw.list_devices()}
        self.assertEqual(set(devices), {"192.168.10.1", "192.168.10.10", "192.168.10.25", "192.168.10.42"})
        self.assertEqual(devices["192.168.10.1"]["times_seen"], 2)
        self.assertEqual(devices["192.168.10.1"]["first_seen"], "2026-11-26T08:02:00Z")
        self.assertEqual(devices["192.168.10.1"]["last_seen"], "2026-11-27T08:02:00Z")
        self.assertEqual(devices["192.168.10.25"]["last_seen"], "2026-11-26T08:02:00Z")
        self.assertEqual(devices["192.168.10.10"]["open_ports"], 3)

    def test_out_of_order_import_does_not_regress_last_seen(self):
        nw = self.make()
        nw.import_nmap_xml(FOLLOWUP, target=RANGE)
        nw.import_nmap_xml(BASELINE, target=RANGE)  # older scan imported later
        d = nw.get_device("192.168.10.10")
        self.assertEqual(d["last_seen"], "2026-11-27T08:02:00Z")
        self.assertEqual(d["first_seen"], "2026-11-26T08:02:00Z")
        self.assertEqual(d["open_ports"], 3)

    def test_list_scans_newest_first_and_filters(self):
        nw = self.make()
        old, new = nw.load_demo_data()
        self.assertEqual([s["id"] for s in nw.list_scans()], [new, old])
        self.assertEqual(nw.list_scans(target="192.168.10.0/24", status="failed"), [])
        self.assertEqual(nw.latest_scan_id(), new)

    def test_device_history(self):
        nw = self.make()
        nw.load_demo_data()
        hist = nw.device_history("192.168.10.10")
        self.assertEqual(len(hist), 2)
        self.assertEqual([p["port"] for p in hist[0]["open_ports"]], [22, 3306, 8080])
        with self.assertRaises(NotFoundError):
            nw.device_history("192.168.10.200")

    def test_table_and_csv_export(self):
        nw = self.make()
        scan_id = nw.save_scan(ScanResult(target=RANGE, hosts=[
            HostResult(ip="192.168.10.9", ports=[]),
            HostResult(ip="192.168.10.8", ports=[PortResult(22, service="ssh"), PortResult(23, state="closed")]),
        ]))
        rows = nw.get_scan_table(scan_id)
        self.assertEqual([(r["ip"], r["port"]) for r in rows], [("192.168.10.8", 22), ("192.168.10.9", None)])
        self.assertEqual(len(nw.get_scan_table(scan_id, open_only=False)), 3)
        parsed = list(csv.DictReader(io.StringIO(nw.export_scan_csv(scan_id))))
        self.assertEqual(parsed[0]["service"], "ssh")

    def test_down_hosts_and_duplicates_are_skipped(self):
        nw = self.make()
        scan_id = nw.save_scan(ScanResult(target=RANGE, hosts=[
            HostResult(ip="192.168.10.2", status="down"),
            HostResult(ip="192.168.10.3", ports=[PortResult(80)]),
            HostResult(ip="192.168.10.3", ports=[PortResult(443)]),
        ]))
        scan = nw.get_scan(scan_id)
        self.assertEqual([h["ip"] for h in scan["hosts"]], ["192.168.10.3"])
        self.assertEqual(scan["open_ports"], 1)

    def test_delete_scan_recomputes_devices(self):
        nw = self.make()
        old, new = nw.load_demo_data()
        nw.delete_scan(new)
        ips = [d["ip"] for d in nw.list_devices()]
        self.assertNotIn("192.168.10.42", ips)  # only seen in deleted scan
        d = nw.get_device("192.168.10.1")
        self.assertEqual((d["last_scan_id"], d["last_seen"]), (old, "2026-11-26T08:02:00Z"))
        with self.assertRaises(NotFoundError):
            nw.get_scan(new)

    def test_summary(self):
        nw = self.make()
        self.assertIsNone(nw.summary()["latest_scan"])
        nw.load_demo_data()
        s = nw.summary()
        self.assertEqual((s["devices"], s["scans_completed"]), (4, 2))
        self.assertEqual(s["top_services"][0], {"service": "http", "count": 3})

    def test_approved_ranges(self):
        nw = self.make()
        nw.add_approved_range("10.0.0.5/24")
        self.assertEqual([r["cidr"] for r in nw.list_approved_ranges()], [RANGE, "10.0.0.0/24"])
        nw.remove_approved_range("10.0.0.0/24")
        with self.assertRaises(NotFoundError):
            nw.remove_approved_range("10.0.0.0/24")


class ComparisonTests(TempDbCase):
    def test_compare_demo_scans(self):
        nw = self.make()
        old, new = nw.load_demo_data()
        diff = nw.compare_with_previous(new)
        self.assertTrue(diff["has_changes"])
        self.assertEqual((diff["old_scan_id"], diff["new_scan_id"]), (old, new))
        self.assertEqual([h["ip"] for h in diff["new_hosts"]], ["192.168.10.42"])
        self.assertEqual(diff["new_hosts"][0]["open_ports"], [80, 631, 9100])
        self.assertEqual([h["ip"] for h in diff["missing_hosts"]], ["192.168.10.25"])
        self.assertEqual([(p["ip"], p["port"]) for p in diff["opened_ports"]], [("192.168.10.10", 8080)])
        self.assertEqual([(p["ip"], p["port"]) for p in diff["closed_ports"]], [("192.168.10.1", 23)])
        change = diff["changed_services"][0]
        self.assertEqual((change["port"], change["before"]["version"], change["after"]["version"]),
                         (3306, "8.0.35", "8.0.40"))

    def test_no_previous_and_identical(self):
        nw = self.make()
        first = nw.import_nmap_xml(BASELINE, target=RANGE)
        self.assertIsNone(nw.compare_with_previous(first))
        second = nw.import_nmap_xml(BASELINE, target=RANGE)
        self.assertFalse(nw.compare_with_previous(second)["has_changes"])

    def test_previous_matches_profile(self):
        nw = self.make()
        nw.import_nmap_xml(BASELINE, target=RANGE, profile="discovery")
        svc = nw.import_nmap_xml(FOLLOWUP, target=RANGE, profile="service")
        self.assertIsNone(nw.previous_scan_id(svc))


class RunScanTests(TempDbCase):
    def test_run_scan_with_fake_runner(self):
        calls = []
        nw = self.make(runner=lambda t, p: calls.append((t, p)) or BASELINE)
        scan_id = nw.run_scan("192.168.10.99/24", profile="service")
        self.assertEqual(calls, [(RANGE, "service")])
        scan = nw.get_scan(scan_id)
        self.assertEqual((scan["status"], scan["target"], scan["profile"]), ("completed", RANGE, "service"))

    def test_validation_happens_before_scanning(self):
        nw = self.make(runner=lambda t, p: self.fail("runner must not be called"))
        with self.assertRaises(TargetNotAllowedError):
            nw.run_scan("10.1.1.1")
        with self.assertRaises(ValueError):
            nw.run_scan(RANGE, profile="aggressive")
        self.assertEqual(nw.list_scans(), [])

    def test_failure_is_recorded(self):
        def boom(t, p):
            raise ScanError("nmap exploded")

        nw = self.make(runner=boom)
        with self.assertRaises(ScanError):
            nw.run_scan(RANGE)
        failed = nw.list_scans()[0]
        self.assertEqual(failed["status"], "failed")
        self.assertIn("nmap exploded", failed["error"])

    def test_background_scan(self):
        nw = self.make()
        scan_id = nw.run_scan(RANGE, background=True)
        for _ in range(100):
            if nw.get_scan(scan_id)["status"] != "running":
                break
            time.sleep(0.05)
        self.assertEqual(nw.get_scan(scan_id)["status"], "completed")


if __name__ == "__main__":
    unittest.main()
