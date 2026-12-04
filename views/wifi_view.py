"""views/wifi_view.py — FortiGate WiFi & Switch tab. Every table: search + CSV."""

import streamlit as st
import pandas as pd
from views.table_utils import st_table
from views.ui_theme import (
    get_palette,
    get_theme_mode,
    lazy_tabs,
    render_badge,
    render_section_heading,
)


def _toggle_badge(label, value):
    on = str(value).lower() in ["enable", "on", "1", "true"]
    badge = render_badge("ON" if on else "OFF", "allow" if on else "deny")
    st.markdown(
        f'<div class="fw-kv-row"><span class="fw-kv-label">{label}</span>{badge}</div>',
        unsafe_allow_html=True,
    )


def render_wifi(parser):
    tab = lazy_tabs(
        [
            "Managed FortiAPs",
            "SSIDs",
            "FortiAP Profiles",
            "WIDS Profiles",
            "Managed FortiSwitches",
            "Port Policies",
            "NAC Policies",
        ],
        key="fg_wifi_tab",
    )

    if tab == "Managed FortiAPs":
        rows = parser.parse_managed_fortiaps()
        if rows:
            st_table(
                rows, key="fg_managed_aps", export_filename="fg_managed_fortiaps.csv"
            )
        else:
            st.info("No managed FortiAPs configured.")

    elif tab == "SSIDs":
        rows = parser.parse_ssids()
        pal = get_palette()
        is_dark = get_theme_mode() == "dark"
        dis_style = (
            f"background-color:#3d2f18;color:{pal['text']}"
            if is_dark
            else "background-color:#fff3cd;color:#1c1829"
        )

        def _hl_ssid(row):
            if str(row.get("Status", "")).lower() == "disable":
                return [dis_style] * len(row)
            return [""] * len(row)

        if rows:
            en = sum(1 for r in rows if str(r.get("Status", "")).lower() != "disable")
            dis = len(rows) - en
            st_table(
                rows,
                key="fg_ssids",
                style_fn=_hl_ssid,
                export_filename="fg_ssids.csv",
                caption=f"✅ {en} enabled · 🔴 {dis} disabled",
            )
        else:
            st.info("No SSIDs configured.")

    elif tab == "FortiAP Profiles":
        render_section_heading("FortiAP Profiles")
        rows = parser.parse_fortiap_profiles()
        if rows:
            st_table(
                rows, key="fg_ap_profiles", export_filename="fg_fortiap_profiles.csv"
            )
        else:
            st.info("No FortiAP profiles configured.")

    elif tab == "WIDS Profiles":
        render_section_heading("WIDS Profiles")
        rows = parser.parse_wids_profiles()
        if rows:
            st_table(rows, key="fg_wids", export_filename="fg_wids_profiles.csv")
        else:
            st.info("No WIDS profiles configured.")

    elif tab == "Managed FortiSwitches":
        render_section_heading("Managed FortiSwitches")
        rows = parser.parse_managed_switches()
        if rows:
            st_table(rows, key="fg_switches", export_filename="fg_managed_switches.csv")
        else:
            st.info("No managed FortiSwitches configured.")

    elif tab == "Port Policies":
        render_section_heading("FortiSwitch Port Policies")
        rows = parser.parse_switch_port_policies()
        if not rows:
            st.info("No port policies configured.")
        else:
            # searchable summary table at top
            st_table(
                rows, key="fg_port_policies", export_filename="fg_port_policies.csv"
            )
            st.divider()
            # detail expanders
            for row in rows:
                with st.expander(f"Policy: **{row['Name']}**"):
                    c1, c2, c3 = st.columns(3)
                    c1.metric("User Groups", row.get("User Groups", "-"))
                    c2.metric("Guest VLAN", row.get("Guest VLAN", "-"))
                    c3.metric("Auth Delay", f"{row.get('Guest Auth Delay','30')}s")
                    st.markdown("---")
                    _toggle_badge(
                        "MAC Authentication Bypass",
                        row.get("MAC Auth Bypass", "Disable"),
                    )
                    st.markdown("")
                    _toggle_badge(
                        "EAP Pass Through", row.get("EAP Pass Through", "Disable")
                    )
                    st.markdown("")
                    _toggle_badge(
                        "Override RADIUS Timeout", row.get("Override RADIUS", "Disable")
                    )

    elif tab == "NAC Policies":
        st.markdown("#### NAC Policies")
        rows = parser.parse_nac_policies()
        if rows:
            st_table(rows, key="fg_nac", export_filename="fg_nac_policies.csv")
        else:
            st.info("No NAC policies configured.")
