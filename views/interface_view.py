"""views/interface_view.py — FortiGate & Palo Alto interface tables."""

import streamlit as st
import pandas as pd
from views.table_utils import st_table
from views.ui_theme import get_interface_category_colors, render_color_legend, render_section_heading


def render_interface_table(rows: list, vendor: str):
    render_section_heading("Interfaces")
    if not rows:
        st.warning("No interface data found.")
        return

    df = pd.DataFrame(rows)
    colors = get_interface_category_colors()
    zone_bg, zone_fg = colors["zone"]
    hw_bg, hw_fg = colors["aggregate"]
    sub_bg, sub_fg = colors["subinterface"]
    dis_bg, dis_fg = colors["disabled"]

    def _style(row):
        name = str(row.get("Name", ""))
        status = str(row.get("Status", "Enable")).lower()
        itype = str(row.get("Type", "")).strip().lower()
        if itype == "zone":
            return [
                f"background-color:{zone_bg};font-weight:bold;color:{zone_fg}"
            ] * len(row)
        if status == "disable":
            return [
                f"background-color:{dis_bg};color:{dis_fg};text-decoration:line-through"
            ] * len(row)
        if itype in {"hard-switch", "hardwareswitch", "hardware switch", "aggregate", "switch", "redundant"}:
            return [f"background-color:{hw_bg};color:{hw_fg}"] * len(row)
        if itype in {"vlan", "emac-vlan", "sub-interface"} or "\u2517" in name or "\u00a0" in name:
            return [f"background-color:{sub_bg};color:{sub_fg}"] * len(row)
        return [""] * len(row)

    render_color_legend(
        [
            ("Zone", colors["zone"]),
            ("Switch / Aggregate", colors["aggregate"]),
            ("Sub-interface / VLAN", colors["subinterface"]),
            ("Disabled", colors["disabled"]),
        ],
        align="flex-start",
    )
    st.markdown("<div style='margin-bottom:8px'></div>", unsafe_allow_html=True)

    total = len([r for r in rows if r.get("Type", "").lower() != "zone"])
    enabled = len(
        [
            r
            for r in rows
            if str(r.get("Status", "")).lower() == "enable"
            and r.get("Type", "").lower() != "zone"
        ]
    )
    zones = len([r for r in rows if r.get("Type", "").lower() == "zone"])
    vkey = vendor.lower().replace(" ", "_")

    st_table(
        df,
        key=f"iface_{vkey}",
        style_fn=_style,
        caption=f"{enabled} enabled · {total-enabled} disabled · {zones} zones",
        export_filename=f"{vkey}_interfaces.csv",
    )


def render_interfaces(rows: list, vendor: str):
    render_interface_table(rows, vendor)
