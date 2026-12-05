"""Unified Overview view for Palo Alto and FortiGate."""

from __future__ import annotations

from html import escape
import streamlit as st

from utils.config_adapters import build_fortigate_bundle, build_paloalto_bundle
from utils.config_audit import run_config_audit
from utils.exposure_audit import find_fortigate_exposure, find_paloalto_exposure
from utils.lifecycle import (
    build_fortigate_lifecycle_card,
    build_paloalto_lifecycle_card,
    evaluate_fortigate_lifecycle,
    evaluate_paloalto_lifecycle,
)
from views.audit_cards import (
    render_config_audit_section,
    render_exposure_section,
    render_lifecycle_section,
)
from views.ui_theme import (
    render_badge,
    render_hero_card,
    render_kv_card,
    render_section_heading,
    render_status_card,
)

_FG_TIMEZONES = {
    "57": "Asia/Kuala_Lumpur (UTC+8)",
    "0": "UTC",
    "4": "America/New_York (UTC-5)",
    "12": "America/Los_Angeles (UTC-8)",
    "26": "Europe/London (UTC+0)",
    "28": "Europe/Paris (UTC+1)",
    "55": "Asia/Singapore (UTC+8)",
    "29": "Asia/Tokyo (UTC+9)",
}


@st.cache_data(show_spinner=False, max_entries=16)
def _cached_pa_exposure(signature: str, _device_parser, _network_parser):
    return find_paloalto_exposure(_device_parser, _network_parser)


@st.cache_data(show_spinner=False, max_entries=16)
def _cached_fg_exposure(signature: str, _parser):
    return find_fortigate_exposure(_parser)


@st.cache_data(show_spinner=False, max_entries=16)
def _cached_fg_config_audit(signature: str, _parser):
    return run_config_audit(build_fortigate_bundle(_parser))


@st.cache_data(show_spinner=False, max_entries=16)
def _cached_pa_config_audit(
    signature: str,
    _policies_parser,
    _objects_parser,
    _network_parser,
    _dashboard_parser,
):
    return run_config_audit(
        build_paloalto_bundle(
            _policies_parser,
            _objects_parser,
            pa_network_parser=_network_parser,
            pa_dashboard_parser=_dashboard_parser,
        )
    )


def _render_badges_card(title: str, badges: list[tuple[str, str]]) -> None:
    """Render a compact card containing status/feature pill badges."""
    badge_html = "".join(render_badge(label, tone) for label, tone in badges)
    st.markdown(
        f'<div class="fw-card" style="padding:12px 14px">'
        f'<div class="fw-card-title" style="margin-bottom:8px">{escape(title)}</div>'
        f'<div style="display:flex;flex-wrap:wrap;gap:8px">{badge_html}</div>'
        f"</div>",
        unsafe_allow_html=True,
    )


def _render_ha_block(ha_summary: dict) -> None:
    """Render the unified High Availability summary block."""
    st.divider()
    render_section_heading("High Availability")

    if not ha_summary.get("enabled"):
        render_status_card("Not Enabled", "Standalone mode", tone="neutral")
        return

    render_status_card(
        ha_summary.get("title", "Enabled"),
        ha_summary.get("detail", ""),
        tone=ha_summary.get("tone", "allow"),
    )
    metrics = ha_summary.get("metrics") or []
    if metrics:
        cols = st.columns(len(metrics))
        for col, (label, value) in zip(cols, metrics):
            col.metric(label, value)


def render_pa_overview(
    parser,
    device_parser=None,
    network_parser=None,
    policies_parser=None,
    objects_parser=None,
) -> None:
    """Render unified Overview page for a Palo Alto configuration."""
    info = parser.get_system_info()
    ha = parser.get_ha_info()

    hostname = str(info.get("hostname", "Unknown"))
    sw_ver = str(info.get("software_version", "") or "").strip()
    tz = str(info.get("timezone", "") or "").strip()
    subtitle = " | ".join(
        p for p in (f"PAN-OS {sw_ver}" if sw_ver else "", tz if tz != "-" else "") if p
    )

    render_section_heading("General Information")
    render_hero_card("Device Name", hostname, subtitle)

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
        st.metric("Software Version", info.get("software_version", "-") or "-")
        ar_val = info.get("adv_routing", "Off")
        di_val = info.get("dup_ip", "Disable")
        _render_badges_card(
            "Feature Flags",
            [
                (f"Advanced Routing: {ar_val}", "allow" if ar_val == "On" else "deny"),
                (f"Duplicate IP: {di_val}", "allow" if di_val == "Enable" else "neutral"),
            ],
        )

    if not ha.get("enabled"):
        ha_summary = {"enabled": False}
    else:
        mode = ha.get("mode", "active-passive")
        mode_label = "Active-Passive" if mode == "active-passive" else "Active-Active"
        tone = "allow" if mode == "active-passive" else "info"
        local_state = "Active" if mode == "active-passive" else "Active-Primary"
        ha_summary = {
            "enabled": True,
            "title": mode_label,
            "detail": f"Group ID: {ha.get('group_id', '-')}",
            "tone": tone,
            "metrics": [
                ("Local State", local_state),
                ("Peer IP", ha.get("peer_ip", "-")),
                ("HA1 Interface", ha.get("ha1_intf", "-")),
                ("HA2 Interface", ha.get("ha2_intf", "-")),
            ],
        }
    _render_ha_block(ha_summary)

    sig = st.session_state.get("content_hash") or f"{hostname}:{sw_ver}"
    version_raw = info.get("detail_version") or sw_ver
    is_exact = bool(info.get("version_is_exact", True))

    st.divider()
    render_section_heading("Lifecycle & Firmware")
    render_lifecycle_section(
        card_builder=build_paloalto_lifecycle_card,
        evaluate_fn=lambda allow_online, cache_only: evaluate_paloalto_lifecycle(
            version_raw,
            is_exact_version=is_exact,
            allow_online=allow_online,
            cache_only=cache_only,
        ),
        state_key="pa",
        signature=str(sig),
    )

    findings = []
    if device_parser is not None and network_parser is not None:
        findings = _cached_pa_exposure(str(sig), device_parser, network_parser)
        render_exposure_section(
            findings,
            key_prefix="pa",
            signature=str(sig),
            title="Public Management Exposure",
        )

    if policies_parser is not None and objects_parser is not None:
        audit_report = _cached_pa_config_audit(
            str(sig),
            policies_parser,
            objects_parser,
            network_parser,
            parser,
        )
        render_config_audit_section(
            audit_report,
            exposure_findings=findings,
            key_prefix="pa",
        )


def render_fg_overview(parser) -> None:
    """Render unified Overview page for a FortiGate configuration."""
    hostname = parser.get_hostname()

    try:
        dns = parser.get_dns()
        dns_primary = dns.get("primary", "Unknown")
        dns_secondary = dns.get("secondary", "Unknown")
    except Exception:
        dns_primary = "Unknown"
        dns_secondary = "Unknown"

    try:
        wan_ip = parser.get_wan_ip()
    except Exception:
        wan_ip = "Unknown"

    try:
        serial = parser.get_serial_number()
    except Exception:
        serial = "Unknown"

    try:
        firmware = parser.get_firmware_version()
    except Exception:
        firmware = "Unknown"

    meta = parser.get_source_metadata() if hasattr(parser, "get_source_metadata") else {}
    model_raw = meta.get("hardware_model") or None
    fw_raw = meta.get("firmware_version") or firmware
    sn_raw = meta.get("serial_number") or serial

    try:
        sys_settings = parser.parse_system_settings() if hasattr(parser, "parse_system_settings") else {}
    except Exception:
        sys_settings = {}
    tz_raw = str(sys_settings.get("timezone", "") or "").strip()
    tz_disp = _FG_TIMEZONES.get(tz_raw, f"TZ {tz_raw}" if tz_raw else "—")
    vdom_status = str(sys_settings.get("vdom_status", "disable") or "disable")
    fgd_sub = str(sys_settings.get("fgd_alert_subscription", "disable") or "disable")

    subtitle_parts = []
    if firmware and firmware != "Unknown":
        subtitle_parts.append(f"FortiOS {firmware}")
    if model_raw and model_raw != "Unknown":
        subtitle_parts.append(str(model_raw))
    if serial and serial != "Unknown":
        subtitle_parts.append(f"SN: {serial}")
    if tz_disp != "—":
        subtitle_parts.append(tz_disp)

    render_section_heading("General Information")
    render_hero_card("Device Name", str(hostname), " | ".join(subtitle_parts))

    wan_addr, wan_mask = wan_ip, "—"
    if "/" in str(wan_ip):
        parts = str(wan_ip).split("/", 1)
        wan_addr, wan_mask = parts[0].strip(), parts[1].strip()

    c1, c2, c3 = st.columns(3)
    with c1:
        st.metric("WAN IP Address", wan_addr)
        st.metric("WAN Netmask", wan_mask)
        st.metric("Serial Number", serial)
    with c2:
        st.metric("Timezone", tz_disp)
        render_kv_card(
            "DNS Servers",
            [("Primary DNS", str(dns_primary)), ("Secondary DNS", str(dns_secondary))],
        )
    with c3:
        st.metric("Firmware", firmware)
        vdom_on = vdom_status.lower() in ("enable", "yes", "on", "1", "true")
        fgd_on = fgd_sub.lower() in ("enable", "yes", "on", "1", "true")
        _render_badges_card(
            "Feature Flags",
            [
                (f"VDOM Mode: {'Multi-VDOM' if vdom_on else 'Single'}", "info" if vdom_on else "neutral"),
                (f"FortiGuard Alerts: {'On' if fgd_on else 'Off'}", "allow" if fgd_on else "neutral"),
            ],
        )

    try:
        ha = parser.get_ha_config() if hasattr(parser, "get_ha_config") else {"enabled": False}
    except Exception:
        ha = {"enabled": False}

    if not ha.get("enabled"):
        ha_summary = {"enabled": False}
    else:
        mode_label = str(ha.get("mode", "Enabled"))
        tone = "allow" if "passive" in mode_label.lower() else "info"
        pickup_on = str(ha.get("session_pickup", "disable")).lower() == "enable"
        ha_summary = {
            "enabled": True,
            "title": mode_label,
            "detail": f"Group Name: {ha.get('group_name', '-')}",
            "tone": tone,
            "metrics": [
                ("Mode", mode_label),
                ("Group Name", ha.get("group_name", "-")),
                ("Priority", ha.get("priority", "-")),
                ("Session Pickup", "Enabled" if pickup_on else "Disabled"),
            ],
        }
    _render_ha_block(ha_summary)

    sig = st.session_state.get("content_hash") or f"{hostname}:{sn_raw}:{fw_raw}"

    st.divider()
    render_section_heading("Lifecycle & Firmware")
    render_lifecycle_section(
        card_builder=build_fortigate_lifecycle_card,
        evaluate_fn=lambda allow_online, cache_only: evaluate_fortigate_lifecycle(
            model_raw,
            fw_raw,
            serial_raw=sn_raw,
            allow_online=allow_online,
            cache_only=cache_only,
        ),
        state_key="fg",
        signature=str(sig),
    )

    findings = _cached_fg_exposure(str(sig), parser)
    render_exposure_section(
        findings,
        key_prefix="fg",
        signature=str(sig),
        title="Public Management & High-Risk VIP Exposure",
    )

    audit_report = _cached_fg_config_audit(str(sig), parser)
    render_config_audit_section(
        audit_report,
        exposure_findings=findings,
        key_prefix="fg",
    )
