"""views/interface_view.py — FortiGate & Palo Alto interface tables."""

import streamlit as st
import pandas as pd
from views.table_utils import st_table
from views.ui_theme import get_palette, get_theme_mode


def render_interface_table(rows: list, vendor: str):
    if not rows:
        st.warning("No interface data found.")
        return

    df = pd.DataFrame(rows)
    pal = get_palette()
    is_dark = get_theme_mode() == "dark"

    zone_bg = pal["surface_alt"]
    hw_bg = "#1b2c44" if is_dark else "#eaf4fb"
    sub_bg = pal["surface"] if is_dark else pal["bg"]
    dis_bg = pal["row_disabled_bg"]

    def _style(row):
        name = str(row.get("Name", ""))
        status = str(row.get("Status", "Enable")).lower()
        itype = str(row.get("Type", "")).lower()
        if itype == "zone":
            return [
                f"background-color:{zone_bg};font-weight:bold;color:{pal['text']}"
            ] * len(row)
        if status == "disable":
            return [
                f"background-color:{dis_bg};color:{pal['row_disabled_fg']};text-decoration:line-through"
            ] * len(row)
        if itype == "hardwareswitch":
            return [f"background-color:{hw_bg};color:{pal['text']}"] * len(row)
        if "\u2517" in name or "\u00a0" in name:
            return [f"background-color:{sub_bg};color:{pal['text']}"] * len(row)
        return [""] * len(row)

    c1, c2, c3, c4 = st.columns(4)
    c1.markdown(
        f'<div style="background:{zone_bg};border:1px solid var(--fw-border);border-radius:8px;padding:6px 10px;'
        f'font-size:12px;font-weight:600;color:var(--fw-text);text-align:center">Zone</div>',
        unsafe_allow_html=True,
    )
    c2.markdown(
        f'<div style="background:{hw_bg};border:1px solid var(--fw-border);border-radius:8px;padding:6px 10px;'
        f'font-size:12px;color:var(--fw-text);text-align:center">Hardware Switch</div>',
        unsafe_allow_html=True,
    )
    c3.markdown(
        f'<div style="background:{sub_bg};border:1px solid var(--fw-border);border-radius:8px;padding:6px 10px;'
        f'font-size:12px;color:var(--fw-text-muted);text-align:center">Sub-interface / VLAN</div>',
        unsafe_allow_html=True,
    )
    c4.markdown(
        f'<div style="background:{dis_bg};border:1px solid var(--fw-border);border-radius:8px;padding:6px 10px;'
        f'font-size:12px;color:var(--fw-danger);text-align:center">Disabled</div>',
        unsafe_allow_html=True,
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
