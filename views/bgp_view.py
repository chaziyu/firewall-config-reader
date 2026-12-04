"""
views/bgp_view.py
Renders BGP information inside the FortiGate Network tab.
"""
import streamlit as st
import pandas as pd

from parsers.fortigate_bgp import FortiGateBGPParser
from views.table_utils import st_table
from views.ui_theme import render_section_heading


def render_bgp(fg):
    """Call this inside the Network tab to add a BGP section."""
    raw = getattr(fg, "raw_text", None) or getattr(fg, "config", None) or getattr(fg, "_text", None) or ""
    parser = FortiGateBGPParser(raw)
    data = parser.get_bgp_summary()

    st.markdown("---")
    render_section_heading("BGP")

    if not data:
        st.info("No BGP configuration found.")
        return

    # Summary row
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Local AS",        data.get("as", "—"))
    c2.metric("Router-ID",       data.get("router-id", "—"))
    c3.metric("Neighbors",       str(len(data.get("neighbors", []))))
    c4.metric("Networks",        str(len(data.get("networks", []))))

    # Neighbors table
    neighbors = data.get("neighbors", [])
    if neighbors:
        st.markdown("**BGP Neighbors**")
        cols = ["name", "remote-as", "connect-timer", "keepalive-timer",
                "holdtime-timer", "update-source", "interface",
                "description", "password", "prefix-list-in", "prefix-list-out"]
        rows = [{c: nb.get(c, "") for c in cols} for nb in neighbors]
        df = pd.DataFrame(rows).rename(columns={
            "name": "IP/Name", "remote-as": "Remote AS",
            "connect-timer": "Connect Timer", "keepalive-timer": "Keepalive",
            "holdtime-timer": "Hold Time", "update-source": "Update Source",
            "interface": "Interface", "description": "Description",
            "prefix-list-in": "PL In", "prefix-list-out": "PL Out",
        })
        df = df.loc[:, (df != "").any(axis=0)]
        st_table(df, key="fg_bgp_neighbors", export_filename="bgp_neighbors.csv")
    else:
        st.info("No BGP neighbors configured.")

    # Redistribute
    redist = data.get("redistribute", [])
    if redist:
        with st.expander("Redistribute"):
            st_table(redist, key="fg_bgp_redistribute", export_filename="bgp_redistribute.csv")

    # Networks
    networks = data.get("networks", [])
    if networks:
        with st.expander("BGP Networks"):
            st_table(networks, key="fg_bgp_networks", export_filename="bgp_networks.csv")
