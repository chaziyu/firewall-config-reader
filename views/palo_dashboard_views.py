"""Palo Alto Dashboard view."""

from html import escape
import streamlit as st
from parsers.paloalto import PaloAltoParser
from views.ui_theme import render_badge, render_section_heading, render_status_card


def render_pa_dashboard(parser: PaloAltoParser):
    info = parser.get_system_info()
    ha = parser.get_ha_info()

    render_section_heading("General Information")

    hostname = escape(str(info.get("hostname", "Unknown")))
    sw_ver = escape(str(info.get("software_version", "")))
    tz = escape(str(info.get("timezone", "")))

    st.markdown(
        f'<div class="fw-card" style="border-left:4px solid var(--fw-accent)">'
        f'<div class="fw-card-title">Device Name</div>'
        f'<div class="fw-card-value">{hostname}</div>'
        f'<div class="fw-card-sub">PAN-OS {sw_ver} | {tz}</div>'
        f"</div>",
        unsafe_allow_html=True,
    )

    c1, c2, c3 = st.columns(3)
    with c1:
        st.metric("MGT IP Address", info.get("ip_address", "-"))
        st.metric("MGT Netmask", info.get("netmask", "-"))
        st.metric("MGT Default GW", info.get("default_gateway", "-") or "—")
    with c2:
        st.metric("IPv6 Address", info.get("ipv6_address", "Unknown"))
        st.metric("IPv6 Link Local", info.get("ipv6_link_local", "Unknown"))
        st.metric("IPv6 Default GW", info.get("ipv6_gateway", "") or "—")
    with c3:
        st.metric("Software Version", info.get("software_version", "-"))
        ar_val = info.get("adv_routing", "Off")
        di_val = info.get("dup_ip", "Disable")
        ar_badge = render_badge(
            f"Advanced Routing: {ar_val}",
            "allow" if ar_val == "On" else "deny",
        )
        di_badge = render_badge(
            f"Duplicate IP: {di_val}",
            "allow" if di_val == "Enable" else "neutral",
        )
        st.markdown(
            f'<div class="fw-card" style="margin-top:8px;padding:12px 14px">'
            f'<div class="fw-card-title" style="margin-bottom:8px">Feature Flags</div>'
            f'<div style="display:flex;flex-wrap:wrap;gap:8px">{ar_badge}{di_badge}</div>'
            f"</div>",
            unsafe_allow_html=True,
        )

    st.divider()
    render_section_heading("High Availability")

    if not ha.get("enabled"):
        render_status_card("Not Enabled", "Standalone mode", tone="neutral")
    else:
        mode = ha.get("mode", "active-passive")
        mode_label = "Active-Passive" if mode == "active-passive" else "Active-Active"
        tone = "allow" if mode == "active-passive" else "info"
        states = (
            ["Active", "Passive"]
            if mode == "active-passive"
            else ["Active-Primary", "Active-Secondary"]
        )
        render_status_card(
            mode_label,
            f"Group ID: {ha.get('group_id', '-')}",
            tone=tone,
        )
        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Local State", states[0])
        c2.metric("Peer IP", ha.get("peer_ip", "-"))
        c3.metric("HA1 Interface", ha.get("ha1_intf", "-"))
        c4.metric("HA2 Interface", ha.get("ha2_intf", "-"))
