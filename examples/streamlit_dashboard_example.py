"""Minimal Streamlit page showing how the dashboard calls the backend.

This is a wiring example for the dashboard owner, not the final UI.

    pip install streamlit pandas
    python -m netwatch demo                      # optional: sample data
    streamlit run examples/streamlit_dashboard_example.py
"""

import sys
from pathlib import Path

import pandas as pd
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # so `netwatch` imports from the repo root
from netwatch import NetWatch, NetWatchError  # noqa: E402


@st.cache_resource
def backend() -> NetWatch:
    return NetWatch()  # thread-safe: every call opens its own connection


nw = backend()
st.set_page_config(page_title="NetWatch", layout="wide")
st.title("NetWatch")

# --- Summary ----------------------------------------------------------
s = nw.summary()
c1, c2, c3 = st.columns(3)
c1.metric("Devices seen", s["devices"])
c2.metric("Completed scans", s["scans_completed"])
c3.metric("Open ports (latest scan)", s["latest_scan"]["open_ports"] if s["latest_scan"] else 0)

# --- Run a scan -------------------------------------------------------
with st.sidebar:
    st.header("New scan")
    ranges = [r["cidr"] for r in nw.list_approved_ranges()]
    st.caption("Approved: " + (", ".join(ranges) or "none"))
    target = st.text_input("Target (IP or CIDR)", ranges[0] if ranges else "")
    profiles = nw.scan_profiles()
    profile = st.selectbox("Profile", list(profiles), format_func=lambda p: f"{p}: {profiles[p]}")
    if st.button("Run scan"):
        try:
            with st.spinner("Scanning..."):
                new_id = nw.run_scan(target, profile)
            st.success(f"Scan {new_id} completed")
        except NetWatchError as exc:
            st.error(str(exc))

# --- Scan history and details -----------------------------------------
scans = nw.list_scans(limit=100)
st.subheader("Scan history")
st.dataframe(pd.DataFrame(scans), use_container_width=True, hide_index=True)

completed = [x for x in scans if x["status"] == "completed"]
if completed:
    scan_id = st.selectbox("Scan", [x["id"] for x in completed],
                           format_func=lambda i: next(f"#{x['id']} {x['target']} {x['started_at']}" for x in completed if x["id"] == i))
    st.subheader("Hosts and open ports")
    st.dataframe(pd.DataFrame(nw.get_scan_table(scan_id)), use_container_width=True, hide_index=True)
    st.download_button("Download CSV", nw.export_scan_csv(scan_id), file_name=f"netwatch_scan_{scan_id}.csv")

    st.subheader("Changes since previous scan")
    diff = nw.compare_with_previous(scan_id)
    if diff is None:
        st.info("No earlier scan of this target/profile to compare with.")
    elif not diff["has_changes"]:
        st.success("No changes.")
    else:
        for title, key in [("New hosts", "new_hosts"), ("Missing hosts", "missing_hosts"),
                           ("Opened ports", "opened_ports"), ("Closed ports", "closed_ports")]:
            if diff[key]:
                st.write(f"**{title}**")
                st.dataframe(pd.DataFrame(diff[key]), hide_index=True)
        if diff["changed_services"]:
            st.write("**Changed services**")
            st.dataframe(pd.json_normalize(diff["changed_services"]), hide_index=True)

# --- Inventory ----------------------------------------------------------
st.subheader("Device inventory")
devices = nw.list_devices()
st.dataframe(pd.DataFrame(devices), use_container_width=True, hide_index=True)
if devices:
    ip = st.selectbox("Device history", [d["ip"] for d in devices])
    st.json(nw.device_history(ip), expanded=False)
