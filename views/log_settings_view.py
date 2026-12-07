"""
views/log_settings_view.py
FortiGate — Log & Report tab (beside System in main tabs).

Sub-tabs:
  📋 Log Settings   — Global Settings, Local Logs, GUI Preferences
  ⚖️  Threat Weight  — Application, IPS, Botnet, Malware, Packet, Web, Risk Levels

THEME FIX: every helper below previously hardcoded colors meant for dark
mode only (e.g. text color #e6edf3, a light gray, on an assumed-dark
background). When the app's light theme was active, that produced
near-invisible text on a white background. All helpers now read
st.session_state.theme and pick a contrasting palette for either mode.
"""

from __future__ import annotations
import io
import streamlit as st
import pandas as pd
from views.table_utils import st_table
from views.ui_theme import (
    lazy_tabs,
    render_label_upper,
    render_log_category_row,
    render_log_risk_card,
    render_log_status_row,
    render_section_heading,
    render_spacer,
)


# ── helpers ────────────────────────────────────────────────────────────────────


def _on(v: str) -> bool:
    return str(v or "disable").lower() in ("enable", "on", "all", "enabled", "yes", "1")


def _toggle_row(label: str, value: str, hint: str = ""):
    render_log_status_row(label, _on(value), hint)


def _section(icon: str, title: str):
    render_section_heading(title)


def _card(title: str):
    render_label_upper(title)


def _csv_dl(rows: list, fname: str, key: str):
    if not rows:
        return
    buf = io.StringIO()
    pd.DataFrame(rows).to_csv(buf, index=False)
    st.download_button(
        "⬇️ Export CSV", buf.getvalue(), file_name=fname, mime="text/csv", key=key
    )


# ── Threat level badge row ──────────────────────────────────────────────────────

_LVL = ["Off", "Low", "Medium", "High", "Critical"]


def _level_row(label: str, chosen: str):
    render_log_category_row(label, _LVL, chosen)


# ── LOG SETTINGS sub-tab ───────────────────────────────────────────────────────


def _log_settings_tab(fg):
    log = fg.parse_log_settings()
    rows: list[dict] = []

    _section("🌐", "Global Settings")

    _card("UUIDs in Traffic Logs")
    v = log.get("uuid_traffic", "disable")
    _toggle_row(
        "Address", v, "Include policy UUIDs in traffic log (fwpolicy-implicit-log)"
    )
    rows.append({"Section": "Global", "Setting": "UUIDs / Address", "Value": v})

    _card("Log Settings")
    for label, key, hint in [
        ("Event Logging", "event_logging", "local-in-deny-unicast"),
        ("Local Traffic Logging", "local_traffic", "local-in-deny-broadcast"),
        ("Syslog Logging", "syslog", "Disabled by default"),
    ]:
        v = log.get(key, "disable")
        _toggle_row(label, v, hint)
        rows.append({"Section": "Global", "Setting": label, "Value": v})

    _section("🖥️", "GUI Preferences")
    for label, key, hint in [
        ("Resolve Hostnames", "resolve_hosts", "Enabled by default"),
        ("Resolve Unknown Applications", "resolve_apps", "Enabled by default"),
    ]:
        v = log.get(key, "enable")
        _toggle_row(label, v, hint)
        rows.append({"Section": "GUI Prefs", "Setting": label, "Value": v})

    _section("💾", "Local Logs")
    v = log.get("memory", "enable")
    _toggle_row("Memory", v, "Memory logging — enabled by default")
    rows.append({"Section": "Local Logs", "Setting": "Memory", "Value": v})

    render_spacer("md")
    # Searchable summary table + CSV
    with st.expander("📄 View as table / export"):
        st_table(rows, key="log_settings_tbl", export_filename="fg_log_settings.csv")


# ── THREAT WEIGHT sub-tab ──────────────────────────────────────────────────────

_WEB_ORDER = [
    "Drug Abuse",
    "Hacking",
    "Illegal or Unethical",
    "Discrimination",
    "Explicit Violence",
    "Extremist Groups",
    "Proxy Avoidance",
    "Plagiarism",
    "Child Sexual Abuse",
    "Peer-to-peer File Sharing",
    "Pornography",
    "Terrorism",
    "Phishing",
    "Spam URLs",
    "Malicious Websites",
    "Blocked URLs",
]
_MALWARE_ORDER = [
    "Virus Detected",
    "FortiNDR Virus Detected",
    "FortiSandbox Virus Detected",
    "File Blocked",
    "Blocked Command",
    "Oversized File",
    "Virus Scan Error",
    "Switch Protocol",
    "MIME Fragmented",
    "Virus File Type Executable",
    "Virus Outbreak Prevention Event",
    "Content Disarm",
    "Malware List",
    "EMS Threat Feed",
    "FortiSandbox Malicious",
    "FortiSandbox High Risk",
    "FortiSandbox Medium Risk",
]
_MALWARE_KEY = {
    "Virus Detected": "virus",
    "FortiNDR Virus Detected": "fortindr_virus",
    "FortiSandbox Virus Detected": "fortisandbox_virus",
    "File Blocked": "file_block",
    "Blocked Command": "command_block",
    "Oversized File": "oversize",
    "Virus Scan Error": "virus_scan_error",
    "Switch Protocol": "switch_proto",
    "MIME Fragmented": "mime_fragmented",
    "Virus File Type Executable": "virus_file_type_executable",
    "Virus Outbreak Prevention Event": "outbreak_prevention",
    "Content Disarm": "cdn",
    "Malware List": "malware_list",
    "EMS Threat Feed": "ems_threat_feed",
    "FortiSandbox Malicious": "fortisandbox_malicious",
    "FortiSandbox High Risk": "fortisandbox_high_risk",
    "FortiSandbox Medium Risk": "fortisandbox_medium_risk",
}


def _threat_weight_tab(fg):
    tw = fg.parse_threat_weight()
    export: list[dict] = []

    if not tw:
        st.info("ℹ️ No `config log threat-weight` block found in this configuration.")
        return

    _toggle_row("Log Threat Weight", tw.get("status", "enable"))
    export.append(
        {
            "Section": "Master",
            "Item": "Log Threat Weight",
            "Level": tw.get("status", "enable"),
        }
    )
    st.markdown("---")

    # Application Protection
    _section("📦", "Application Protection")
    for name in ["P2P", "Proxy"]:
        level = tw.get("application", {}).get(name, "Off")
        _level_row(name, level)
        export.append({"Section": "Application", "Item": name, "Level": level})

    # IPS Severity
    _section("🛡️", "Intrusion Prevention Detection Severity")
    ips = tw.get("ips_score", {})
    for item, key in [
        ("Informational", "info"),
        ("Low", "low"),
        ("Medium", "medium"),
        ("High", "high"),
        ("Critical", "critical"),
    ]:
        level = ips.get(key, "Off")
        _level_row(item, level)
        export.append({"Section": "IPS Severity", "Item": item, "Level": level})

    # Botnet
    _section("🕷️", "Botnet Communication")
    v = tw.get("botnet_connection", "Off")
    _level_row("Botnet Communication", v)
    export.append({"Section": "Botnet", "Item": "Botnet Communication", "Level": v})

    # Malware Detection
    _section("🦠", "Malware Detection")
    for item in _MALWARE_ORDER:
        level = tw.get(_MALWARE_KEY.get(item, ""), "Off")
        _level_row(item, level)
        export.append({"Section": "Malware", "Item": item, "Level": level})

    # Packet Inspection
    _section("📡", "Packet Based Inspection")
    for item, key in [
        ("Blocked Connection", "blocked_connection"),
        ("Failed Connection", "failed_connection"),
    ]:
        level = tw.get(key, "Off")
        _level_row(item, level)
        export.append({"Section": "Packet", "Item": item, "Level": level})

    # Web Activity
    _section("🌐", "Web Activity")
    web = tw.get("web", {})
    for item in _WEB_ORDER:
        level = web.get(item, "Off")
        _level_row(item, level)
        export.append({"Section": "Web Activity", "Item": item, "Level": level})

    # Risk Level Values
    _section("⚖️", "Risk Level Values")
    lmap = tw.get("level", {})
    rdefs = [
        ("Low", lmap.get("low", "5")),
        ("Medium", lmap.get("medium", "10")),
        ("High", lmap.get("high", "30")),
        ("Critical", lmap.get("critical", "50")),
    ]
    for col, (name, val) in zip(st.columns(4), rdefs):
        render_log_risk_card(name, str(val), name, container=col)
        export.append({"Section": "Risk Levels", "Item": name, "Level": val})

    render_spacer("md")
    # Searchable table + CSV
    with st.expander("📄 View full threat weight as table / export"):
        st_table(export, key="tw_full_tbl", export_filename="fg_threat_weight.csv")


# ── Entry point ────────────────────────────────────────────────────────────────


def render_log_settings(fg):
    """Called from app.py as the 'Log & Report' section."""
    tab = lazy_tabs(["Log Settings", "Threat Weight"], key="fg_log_tab")
    if tab == "Log Settings":
        _log_settings_tab(fg)
    elif tab == "Threat Weight":
        _threat_weight_tab(fg)
