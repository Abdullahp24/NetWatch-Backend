"""Compare two stored scan snapshots.

Works on the dicts returned by ``Repository.get_scan()``; it is pure Python
with no database access, so it is easy to unit-test or extend with extra
change rules.
"""

from __future__ import annotations

from .targets import ip_sort_key

_SERVICE_FIELDS = ("service", "product", "version")


def _open_ports(host: dict) -> dict[tuple[int, str], dict]:
    return {(p["port"], p["protocol"]): p for p in host["ports"] if p["state"] == "open"}


def _host_brief(host: dict) -> dict:
    return {
        "ip": host["ip"],
        "hostname": host["hostname"],
        "mac": host["mac"],
        "vendor": host["vendor"],
        "open_ports": sorted(p["port"] for p in host["ports"] if p["state"] == "open"),
    }


def _port_brief(ip: str, port: dict) -> dict:
    return {
        "ip": ip,
        "port": port["port"],
        "protocol": port["protocol"],
        "service": port["service"],
        "product": port["product"],
        "version": port["version"],
    }


def diff_snapshots(old: dict, new: dict) -> dict:
    """Return what changed between scan ``old`` and scan ``new``.

    * new_hosts / missing_hosts: hosts up in only one of the two scans
      (their ports are listed inside each host entry).
    * opened_ports / closed_ports: open-port changes on hosts present in both.
    * changed_services: same open port, different service/product/version.
    """
    old_hosts = {h["ip"]: h for h in old["hosts"]}
    new_hosts = {h["ip"]: h for h in new["hosts"]}

    result = {
        "old_scan_id": old["id"],
        "new_scan_id": new["id"],
        "new_hosts": [_host_brief(new_hosts[ip]) for ip in new_hosts.keys() - old_hosts.keys()],
        "missing_hosts": [_host_brief(old_hosts[ip]) for ip in old_hosts.keys() - new_hosts.keys()],
        "opened_ports": [],
        "closed_ports": [],
        "changed_services": [],
    }

    for ip in old_hosts.keys() & new_hosts.keys():
        before, after = _open_ports(old_hosts[ip]), _open_ports(new_hosts[ip])
        for key in after.keys() - before.keys():
            result["opened_ports"].append(_port_brief(ip, after[key]))
        for key in before.keys() - after.keys():
            result["closed_ports"].append(_port_brief(ip, before[key]))
        for key in before.keys() & after.keys():
            b, a = before[key], after[key]
            if any(b[f] != a[f] for f in _SERVICE_FIELDS):
                result["changed_services"].append(
                    {
                        "ip": ip,
                        "port": key[0],
                        "protocol": key[1],
                        "before": {f: b[f] for f in _SERVICE_FIELDS},
                        "after": {f: a[f] for f in _SERVICE_FIELDS},
                    }
                )

    _sort(result)
    result["has_changes"] = any(
        result[k] for k in ("new_hosts", "missing_hosts", "opened_ports", "closed_ports", "changed_services")
    )
    return result


def _sort(result: dict) -> None:
    for key in ("new_hosts", "missing_hosts"):
        result[key].sort(key=lambda h: ip_sort_key(h["ip"]))
    for key in ("opened_ports", "closed_ports", "changed_services"):
        result[key].sort(key=lambda p: (ip_sort_key(p["ip"]), p["port"], p["protocol"]))
