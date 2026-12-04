"""views/user_view.py — FortiGate User & Auth tab with search + CSV on every table."""

import streamlit as st
import pandas as pd
from views.table_utils import st_table
from views.ui_theme import (
    get_palette,
    get_theme_mode,
    lazy_tabs,
    render_section_heading,
    render_toggle,
)


def _toggle(label, value):
    render_toggle(label, value)


def render_user_auth(parser):
    tab = lazy_tabs(
        [
            "User Definition",
            "User Groups",
            "Guest Management",
            "LDAP Servers",
            "RADIUS Servers",
            "Single Sign-On",
            "FortiToken",
            "Auth Settings",
        ],
        key="fg_user_tab",
    )

    if tab == "User Definition":
        rows = parser.parse_user_local()
        if rows:
            pal = get_palette()
            is_dark = get_theme_mode() == "dark"
            dis_style = (
                f"background-color:#3d2f18;color:{pal['text']}"
                if is_dark
                else "background-color:#fff3cd;color:#1c1829"
            )

            def _hl(row):
                if str(row.get("Status", "")).lower() == "disable":
                    return [dis_style] * len(row)
                return [""] * len(row)

            en = sum(1 for r in rows if str(r.get("Status", "")).lower() != "disable")
            dis = len(rows) - en
            st_table(
                rows,
                key="fg_users",
                style_fn=_hl,
                export_filename="fg_users.csv",
                caption=f"✅ {en} enabled · 🔴 {dis} disabled",
            )
        else:
            st.info("No local users configured.")

    elif tab == "User Groups":
        render_section_heading("User Groups")
        rows = parser.parse_user_groups()
        if rows:
            st_table(rows, key="fg_user_groups", export_filename="fg_user_groups.csv")
        else:
            st.info("No user groups configured.")

    elif tab == "Guest Management":
        render_section_heading("Guest Management")
        rows = parser.parse_guest_users()
        if rows:
            st_table(rows, key="fg_guest_users", export_filename="fg_guest_users.csv")
        else:
            st.info("No guest users configured.")

    elif tab == "LDAP Servers":
        render_section_heading("LDAP Servers")
        rows = parser.parse_ldap()
        if rows:
            st_table(rows, key="fg_ldap", export_filename="fg_ldap_servers.csv")
        else:
            st.info("No LDAP servers configured.")

    elif tab == "RADIUS Servers":
        render_section_heading("RADIUS Servers")
        rows = parser.parse_radius()
        if rows:
            st_table(rows, key="fg_radius", export_filename="fg_radius_servers.csv")
        else:
            st.info("No RADIUS servers configured.")

    elif tab == "Single Sign-On":
        render_section_heading("Single Sign-On (FSSO)")
        rows = parser.parse_fsso()
        if rows:
            st_table(rows, key="fg_fsso", export_filename="fg_fsso.csv")
        else:
            st.info("No FSSO agents configured.")

    elif tab == "FortiToken":
        render_section_heading("FortiToken")
        rows = parser.parse_fortitoken()
        if rows:
            st_table(
                rows,
                key="fg_fortitoken",
                caption=f"Total: {len(rows)} tokens",
                export_filename="fg_fortitokens.csv",
            )
        else:
            st.info("No FortiTokens configured.")

    elif tab == "Auth Settings":
        render_section_heading("Authentication Settings")
        auth = parser.parse_auth_settings()
        if auth:
            c1, c2 = st.columns(2)
            c1.metric("Auth Certificate", auth.get("auth_cert", "-"))
            c2.metric("Auth Timeout", f"{auth.get('auth_timeout','5')} minutes")
            st.divider()
            st.markdown("**Protocol Support**")
            active = [
                p.strip().upper() for p in auth.get("auth_type", "http https").split()
            ]
            for col, proto in zip(st.columns(4), ["HTTP", "HTTPS", "TELNET", "SSH"]):
                ok = proto in active
                col.markdown(
                    f'<div style="background:{"#2ecc71" if ok else "#e74c3c"};'
                    f"color:white;border-radius:10px;padding:10px;text-align:center;"
                    f'font-weight:bold">{proto}<br>'
                    f'<span style="font-size:11px">{"ON" if ok else "OFF"}</span></div>',
                    unsafe_allow_html=True,
                )
            st.divider()
            _toggle(
                "HTTP Redirect to Auth Portal", auth.get("http_redirect", "disable")
            )
        else:
            st.info("No authentication settings found.")
