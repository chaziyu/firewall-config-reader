"""Streamlit interface for offline configuration comparison."""
from pathlib import Path
import pandas as pd
import streamlit as st
from parsers.config_compare import compare

def render_comparison(sanitize_upload):
    st.header("Configuration Comparison")
    st.caption("Compare two backups from the same vendor and configuration scope.")
    vendor = st.radio("Firewall vendor", ["FortiGate", "Palo Alto"], horizontal=True)
    types = ["xml"] if vendor == "Palo Alto" else ["conf", "txt"]
    left, right = st.columns(2)
    with left:
        before = st.file_uploader("Before configuration", type=types, key="compare_before")
    with right:
        after = st.file_uploader("After configuration", type=types, key="compare_after")
    if not before or not after:
        return
    if before.size > 50 * 1024**2 or after.size > 50 * 1024**2:
        st.error("Each configuration must be at most 50 MB.")
        return
    if not st.button("Compare configurations", key="compare_run"):
        return
    before.seek(0)
    after.seek(0)
    a, b = sanitize_upload(before), sanitize_upload(after)
    if a is None or b is None:
        return
    try:
        with st.spinner("Comparing configuration structures..."):
            rows = compare(a, b, vendor)
    except (ValueError, UnicodeError, SyntaxError) as exc:
        st.error(f"Unable to compare configurations: {exc}")
        return
    if not rows:
        st.success("No structural differences detected.")
        return
    df = pd.DataFrame(rows)
    cols = st.columns(3)
    for col, status in zip(cols, ["Added", "Removed", "Modified"]):
        col.metric(status, int((df.Status == status).sum()))
    st.caption("Counts represent changed fields, not unique policies. Explicit settings only; vendor defaults are not inferred. Sensitive fields are masked on a best-effort basis.")
    st.dataframe(df, use_container_width=True, hide_index=True)
    safe = df.map(lambda v: "'" + v if isinstance(v, str) and v.startswith(("=", "+", "-", "@", "\t", "\r")) else v)
    st.download_button("Download comparison CSV", safe.to_csv(index=False).encode("utf-8"), "configuration_comparison.csv", "text/csv")
