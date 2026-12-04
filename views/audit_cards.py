"""Shared Streamlit UI cards for Lifecycle & Firmware and Public Exposure checks."""

from __future__ import annotations

from html import escape
import os
from typing import Any, Callable

import streamlit as st

from utils.exposure import probe_exposure_targets
from utils.user_settings import load_settings
from views.table_utils import st_table
from views.ui_theme import (
    get_palette,
    get_theme_mode,
    render_badge,
    render_section_heading,
    render_status_card,
)


def is_online_lifecycle_enabled() -> bool:
    """Return True if live lifecycle lookups are permitted by environment and user preference."""
    for var in ("DISABLE_ONLINE_CHECKS", "FW_DISABLE_ONLINE_CHECKS"):
        if os.environ.get(var, "").strip().lower() in ("1", "true", "yes"):
            return False
    if "online_lifecycle_checks" in st.session_state:
        return bool(st.session_state["online_lifecycle_checks"])
    val = bool(load_settings().get("online_lifecycle_checks", True))
    st.session_state["online_lifecycle_checks"] = val
    return val


def is_live_probe_allowed() -> bool:
    """Allow local reachability probing in local workbench mode unless explicitly disabled."""
    if os.environ.get("FW_DISABLE_LIVE_PROBE", "").strip().lower() in ("1", "true", "yes"):
        return False
    if os.environ.get("FW_PASSWORD", "") and os.environ.get("FW_ENABLE_LIVE_PROBE", "").strip().lower() not in ("1", "true", "yes"):
        return False
    return True


def render_lifecycle_section(
    *,
    card_builder: Callable[[dict[str, Any]], dict[str, Any]],
    evaluate_fn: Callable[[bool, bool], dict[str, Any]],
    state_key: str,
    signature: str,
) -> None:
    """Render the Lifecycle & Firmware card with instant offline snapshot + optional live refresh."""
    online_allowed = is_online_lifecycle_enabled()
    live_state_key = f"lifecycle_live_{state_key}"
    saved = st.session_state.get(live_state_key)
    if saved and saved.get("signature") == signature:
        result = saved["result"]
    else:
        result = evaluate_fn(online_allowed, True)

    card = card_builder(result)
    badge = card.get("badge") or {"text": "Lifecycle Unknown", "variant": "neutral"}
    badge_html = render_badge(badge["text"], badge["variant"])

    rows_html = "".join(
        f'<div class="fw-kv-row">'
        f'<span class="fw-kv-label">{escape(str(row["label"]))}</span>'
        f'<b class="fw-kv-val">{escape(str(row["value"]))}</b>'
        f"</div>"
        for row in (card.get("rows") or ())
    )

    st.markdown(
        f'<div class="fw-card">'
        f'<div style="display:flex;justify-content:space-between;align-items:center;gap:12px;margin-bottom:8px">'
        f'<div>'
        f'<div class="fw-card-title" style="margin-bottom:2px">{escape(str(card.get("title", "Lifecycle & Firmware")))}</div>'
        f'<div class="fw-card-sub" style="margin-top:0">{escape(str(card.get("subtitle", "")))}</div>'
        f'</div>'
        f'{badge_html}'
        f'</div>'
        f'{rows_html}'
        f'</div>',
        unsafe_allow_html=True,
    )

    if online_allowed and card.get("needs_live_refresh"):
        if st.button("Check Live Lifecycle (endoflife.date)", key=f"{state_key}_refresh_btn"):
            with st.spinner("Checking live lifecycle metadata..."):
                fresh = evaluate_fn(True, False)
            st.session_state[live_state_key] = {"signature": signature, "result": fresh}
            st.rerun()
    elif not online_allowed:
        st.caption("Online lifecycle checks are disabled; showing bundled offline snapshot.")


def render_exposure_section(
    findings: list[dict[str, Any]],
    *,
    key_prefix: str,
    signature: str,
    title: str = "Public Management & High-Risk VIP Exposure",
) -> None:
    """Render static public exposure findings and an optional local TCP/TLS/SSH reachability probe."""
    render_section_heading(title, f"{len(findings)} finding(s)")

    if not findings:
        render_status_card(
            "Clear — No Public Exposure Detected",
            "No active interfaces with public IPs exposing HTTP/HTTPS/SSH or high-risk public VIPs detected.",
            tone="allow",
        )
        return

    crit_count = sum(1 for item in findings if item.get("severity") == "critical")
    warn_count = len(findings) - crit_count
    badges = []
    if crit_count:
        badges.append(render_badge(f"{crit_count} Critical", "deny"))
    if warn_count:
        badges.append(render_badge(f"{warn_count} Warning", "warn"))
    if badges:
        st.markdown(
            f'<div style="display:flex;flex-wrap:wrap;gap:8px;margin-bottom:8px">{"".join(badges)}</div>',
            unsafe_allow_html=True,
        )

    table_rows = [
        {
            "Severity": "Critical" if item.get("severity") == "critical" else "Warning",
            "Scope": item.get("scope", "-"),
            "Interface / VIP": item.get("interface", "-"),
            "IP": item.get("ip", "-"),
            "Exposed Services": ", ".join(item.get("display_protocols") or item.get("protocols") or ()),
            "Restrictions & Notes": item.get("note", "-"),
        }
        for item in findings
    ]

    pal = get_palette()
    is_dark = get_theme_mode() == "dark"
    crit_bg = pal["row_disabled_bg"]
    warn_bg = "#3d2f18" if is_dark else "#fff3cd"
    row_fg = pal["text"]

    def _hl_severity(row):
        sev = str(row.get("Severity", "")).lower()
        if sev == "critical":
            return [f"background-color:{crit_bg};color:{row_fg}"] * len(row)
        if sev == "warning":
            return [f"background-color:{warn_bg};color:{row_fg}"] * len(row)
        return [""] * len(row)

    st_table(
        table_rows,
        key=f"{key_prefix}_exposure_table",
        style_fn=_hl_severity,
        export_filename=f"{key_prefix}_public_exposure.csv",
    )

    has_targets = any(item.get("targets") for item in findings)
    if not has_targets:
        return

    probe_state_key = f"{key_prefix}_probe_state"
    probe_state = st.session_state.get(probe_state_key)
    if probe_state and probe_state.get("signature") != signature:
        st.session_state.pop(probe_state_key, None)
        probe_state = None

    if is_live_probe_allowed():
        if st.button("Verify Live Reachability (Local)", key=f"{key_prefix}_probe_btn"):
            with st.spinner("Testing TCP/TLS/SSH reachability from this host..."):
                result = probe_exposure_targets(findings)
            st.session_state[probe_state_key] = {"signature": signature, "result": result}
            probe_state = st.session_state[probe_state_key]
    else:
        st.caption("Live TCP/TLS/SSH reachability probing is disabled in this environment.")

    if probe_state:
        res = probe_state["result"]
        open_count = res.get("open_count", 0)
        total = res.get("total", 0)
        tone = "deny" if open_count > 0 else "info"
        render_status_card(
            f"Live Probe Completed: {open_count} of {total} port(s) accepted TCP connections",
            "Reachability tested directly from this host.",
            tone=tone,
        )
        probe_rows = [
            {
                "Interface": row["interface"],
                "Public IP": row["ip"],
                "Protocol / Port": f"{row['protocol']} ({row['port']})",
                "Config Severity": row["config_severity"],
                "Status": row["status"].upper(),
                "Live Reachability": row["detail"],
            }
            for row in (res.get("results") or ())
        ]
        if probe_rows:
            def _hl_probe(row):
                status = str(row.get("Status", "")).lower()
                if status == "open":
                    return [f"background-color:{crit_bg};color:{row_fg}"] * len(row)
                if status == "filtered":
                    return [f"background-color:{warn_bg};color:{row_fg}"] * len(row)
                return [""] * len(row)

            st_table(
                probe_rows,
                key=f"{key_prefix}_probe_table",
                style_fn=_hl_probe,
                export_filename=f"{key_prefix}_exposure_probe.csv",
            )
