"""views/system_view.py — FortiGate System tab. Administrators section uses st_table.

THEME FIX: _toggle and _scope_selector previously hardcoded a light-mode-only
palette (e.g. background:#f5f5f5 with no dark-mode counterpart, or vice versa
for other helpers). Both now read st.session_state.theme and pick a
contrasting palette so text/backgrounds stay readable in either mode.
"""

import streamlit as st
import pandas as pd
from views.table_utils import st_table
from views.ui_theme import (
    get_palette,
    get_theme_mode,
    lazy_tabs,
    render_badge,
    render_kv,
    render_section_heading,
    render_status_card,
    render_toggle,
)


def _palette():
    p = get_palette()
    return {
        "text": p["text"],
        "text_dim": p["text_muted"],
        "off_bg": p["surface_alt"],
        "off_fg": p["text_muted"],
        "sel_bg": p["accent"],
        "unsel_bg": p["surface_alt"],
        "unsel_fg": p["text_muted"],
    }


def _toggle(label, value):
    render_toggle(label, value)


def _scope_selector(current_scope):
    pal = _palette()
    scopes = [
        ("off", "Off"),
        ("admin", "Admin"),
        ("ipsec", "IPSec"),
        ("admin-ipsec", "Both"),
    ]
    cols = st.columns(len(scopes))
    for col, (val, label) in zip(cols, scopes):
        is_sel = current_scope.lower() == val
        bg = pal["sel_bg"] if is_sel else pal["unsel_bg"]
        fg = "white" if is_sel else pal["unsel_fg"]
        col.markdown(
            f'<div style="background:{bg};color:{fg};border-radius:8px;padding:10px;'
            f'text-align:center;font-weight:{"bold" if is_sel else "normal"};font-size:13px">'
            f'{label}{"  ✓" if is_sel else ""}</div>',
            unsafe_allow_html=True,
        )


def _render_sys_tab(parser, tab: str) -> None:
    # ── Administrators — uses st_table ────────────────────────
    if tab == "Administrators":
        render_section_heading("Administrators")
        rows = parser.parse_admins()
        if not rows:
            st.info("No administrators configured.")
        else:
            rows = sorted(
                rows,
                key=lambda x: (0 if x["Profile"] == "super_admin" else 1, x["Name"]),
            )
            pal = get_palette()
            is_dark = get_theme_mode() == "dark"

            def _hl_admin(row):
                if row.get("Profile") == "super_admin":
                    style = f"background-color:#3d2f18;color:{pal['text']}" if is_dark else "background-color:#fef9e7;color:#1c1829"
                    return [style] * len(row)
                return [""] * len(row)

            st_table(
                rows,
                key="fg_admins",
                style_fn=_hl_admin,
                export_filename="fg_administrators.csv",
                caption="Highlighted rows = super_admin",
            )

    # ── Admin Profiles ────────────────────────────────────────
    elif tab == "Admin Profiles":
        profiles = parser.parse_accprofiles()
        if not profiles:
            st.info("No admin profiles configured.")
        else:
            perm_cols = [
                "Security Fabric",
                "FortiView",
                "User & Device",
                "Firewall",
                "Log & Report",
                "Network",
                "System",
                "Security Profile",
                "VPN",
                "WiFi & Switch",
            ]
            COLOURS = {"Read/Write": "#27ae60", "Read": "#2980b9", "None": "#95a5a6"}
            for prof in profiles:
                with st.expander(f"**{prof['name']}**", expanded=False):
                    if prof.get("comments"):
                        st.caption(prof["comments"])
                    cols = st.columns(len(perm_cols))
                    for col, perm in zip(cols, perm_cols):
                        val = prof.get(perm, "None")
                        tone = (
                            "allow"
                            if val == "Read/Write"
                            else ("info" if val == "Read" else "neutral")
                        )
                        badge_html = render_badge(val, tone)
                        col.markdown(
                            f'<div style="text-align:center;padding:6px 2px">'
                            f'<div style="font-size:10.5px;color:var(--fw-text-muted);margin-bottom:4px">{perm}</div>'
                            f"{badge_html}</div>",
                            unsafe_allow_html=True,
                        )

    # ── Settings ──────────────────────────────────────────────
    elif tab == "Settings":
        render_section_heading("System Settings")
        s = parser.parse_system_settings()
        if not s:
            st.info("No system settings found.")
        else:
            TIMEZONES = {
                "57": "Asia/Kuala_Lumpur (UTC+8)",
                "0": "UTC",
                "4": "America/New_York (UTC-5)",
                "12": "America/Los_Angeles (UTC-8)",
                "26": "Europe/London (UTC+0)",
                "28": "Europe/Paris (UTC+1)",
                "55": "Asia/Singapore (UTC+8)",
                "29": "Asia/Tokyo (UTC+9)",
            }
            tz_raw = s.get("timezone", "")
            tz_disp = TIMEZONES.get(tz_raw, f"TZ {tz_raw}")
            c1, c2, c3 = st.columns(3)
            c1.metric("Hostname", s.get("hostname", "-"))
            c2.metric("Time Zone", tz_disp)
            c3.metric("VDOM Mode", s.get("vdom_status", "disable"))
            st.divider()
            _toggle("FortiGuard Updates", s.get("fgd_alert_subscription", "disable"))
            _toggle(
                "Revision Backup on Upgrade",
                s.get("revision_backup_on_upgrade", "disable"),
            )
            if s.get("admin_lockout_threshold"):
                st.metric("Admin Lockout Threshold", s["admin_lockout_threshold"])

    # ── HA ────────────────────────────────────────────────────
    elif tab == "HA":
        render_section_heading("High Availability")
        ha = parser.get_ha_config()

        if not ha.get("enabled"):
            render_status_card("Not Enabled", "Standalone mode", tone="neutral")
        else:
            mode_label = str(ha.get("mode", "Enabled"))
            tone = "allow" if "passive" in mode_label.lower() else "info"
            pickup_on = str(ha.get("session_pickup", "disable")).lower() == "enable"
            render_status_card(
                mode_label,
                f"Group Name: {ha.get('group_name', '-')}",
                tone=tone,
            )
            c1, c2, c3, c4 = st.columns(4)
            c1.metric("Mode", mode_label)
            c2.metric("Group Name", ha.get("group_name", "-"))
            c3.metric("Priority", ha.get("priority", "-"))
            c4.metric("Session Pickup", "Enabled" if pickup_on else "Disabled")

            st.divider()
            _toggle("Override", ha.get("override", "disable"))

            render_section_heading("HA Interfaces")
            hb = ", ".join(ha.get("heartbeat_interfaces") or []) or "None"
            mon = ", ".join(ha.get("monitor_interfaces") or []) or "None"
            render_kv("Heartbeat Interfaces", hb)
            render_kv("Monitor Interfaces", mon)

            st.divider()
            render_section_heading("Management Interface Reservation")
            _toggle("HA Management", ha.get("ha_mgmt_status", "disable"))

            if ha.get("ha_mgmt_status") == "enable":
                mgmt_rows = [
                    {
                        "Interface": m.get("interface", "-"),
                        "Gateway": m.get("gateway", "-"),
                        "Destination Subnet": m.get("destination", "-"),
                    }
                    for m in ha.get("ha_mgmt_interfaces", [])
                ]
                if mgmt_rows:
                    st_table(
                        mgmt_rows,
                        key="fg_ha_mgmt_ifaces",
                        export_filename="fg_ha_mgmt_interfaces.csv",
                    )

    # ── SNMP ──────────────────────────────────────────────────
    elif tab == "SNMP":
        render_section_heading("SNMP")
        try:
            snmp = parser.parse_snmp()
        except AttributeError:
            snmp = {}
        if not snmp:
            st.info("No SNMP configuration found.")
        else:
            c1, c2 = st.columns(2)
            c1.metric("Sys Contact", snmp.get("contact", "-"))
            c2.metric("Sys Location", snmp.get("location", "-"))
            communities = snmp.get("communities", [])
            if communities:
                render_section_heading("Communities")
                st_table(
                    communities,
                    key="fg_snmp_communities",
                    export_filename="fg_snmp_communities.csv",
                )
            users = snmp.get("users", [])
            if users:
                render_section_heading("SNMPv3 Users")
                st_table(
                    users, key="fg_snmpv3_users", export_filename="fg_snmpv3_users.csv"
                )

    elif tab == "Log Settings":
        from views.log_settings_view import _log_settings_tab

        _log_settings_tab(parser)

    elif tab == "Threat Weight":
        from views.log_settings_view import _threat_weight_tab

        _threat_weight_tab(parser)


def render_system(parser):
    tab = lazy_tabs(
        [
            "Administrators",
            "Admin Profiles",
            "Settings",
            "HA",
            "SNMP",
        ],
        key="fg_sys_tab",
    )
    _render_sys_tab(parser, tab)


def render_fg_system_logging(parser):
    tab = lazy_tabs(
        [
            "Administrators",
            "Admin Profiles",
            "Settings",
            "HA",
            "SNMP",
            "Log Settings",
            "Threat Weight",
        ],
        key="fg_sys_log_tab",
    )
    _render_sys_tab(parser, tab)
