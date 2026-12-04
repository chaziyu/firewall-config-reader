import re
import streamlit as st
from views.table_utils import st_table
from views.ui_theme import (
    get_interface_category_colors,
    get_palette,
    get_theme_mode,
    lazy_tabs,
    render_section_heading,
    render_toggle,
)


def _slug(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", str(value).lower()).strip("_") or "item"


def _show_table(
    rows,
    empty_msg="Not configured",
    key="sec_table",
    style_fn=None,
    export_filename=None,
):
    if not rows:
        st.info(empty_msg)
        return
    st_table(
        rows,
        key=key,
        style_fn=style_fn,
        export_filename=export_filename or f"{key}.csv",
    )


def _feature_set_badge(feature_set):
    """Display a theme-aware flow/proxy segmented indicator."""
    pal = get_palette()
    is_dark = get_theme_mode() == "dark"
    is_flow = feature_set.lower() in ["flow", "flow-based", ""]

    flow_bg = pal["info"] if is_flow else pal["surface_alt"]
    flow_fg = ("#0c1624" if is_dark else "#ffffff") if is_flow else pal["text_muted"]
    proxy_bg = pal["accent"] if not is_flow else pal["surface_alt"]
    proxy_fg = "#ffffff" if not is_flow else pal["text_muted"]

    st.markdown(
        f'<div style="display:inline-flex;border:1px solid {pal["border"]};'
        f'border-radius:999px;overflow:hidden;margin:4px 0 10px 0;background:{pal["surface_alt"]}">'
        f'<span style="background:{flow_bg};color:{flow_fg};padding:4px 14px;font-size:12px;'
        f'font-weight:{"700" if is_flow else "500"}">Flow-based</span>'
        f'<span style="background:{proxy_bg};color:{proxy_fg};padding:4px 14px;font-size:12px;'
        f'font-weight:{"700" if not is_flow else "500"}">Proxy-based</span>'
        f"</div>",
        unsafe_allow_html=True,
    )


def _toggle(label, value):
    render_toggle(label, value)


_PROFILE_STRIP_LIMIT = 10


def _render_profile_section(title: str, profiles: list, detail_fn, key_prefix: str):
    if not profiles:
        render_section_heading(title)
        st.info("No profiles configured.")
        return

    count_label = f"{len(profiles)} profile" if len(profiles) == 1 else f"{len(profiles)} profiles"
    render_section_heading(title, count_label)

    names: list[str] = []
    by_name: dict[str, dict] = {}
    for profile in profiles:
        name = profile.get("name", "-")
        if name not in by_name:
            names.append(name)
            by_name[name] = profile

    widget_key = f"fg_sec_{key_prefix}_profile"
    if st.session_state.get(widget_key) not in by_name:
        st.session_state.pop(widget_key, None)

    if len(names) <= _PROFILE_STRIP_LIMIT:
        selected = lazy_tabs(names, key=widget_key)
    else:
        selected = st.selectbox("Select profile", names, key=widget_key)

    profile = by_name.get(selected)
    if profile:
        render_section_heading(f"Profile: {selected}")
        detail_fn(profile)


def _av_detail(p):
    _feature_set_badge(p.get("feature_set", "flow"))
    st.markdown(f"**Comment:** {p.get('comment', '-')}")
    _show_table(
        p.get("protocols", []),
        "No protocol scan settings configured.",
        key=f"fg_sec_av_{_slug(p.get('name', ''))}",
        export_filename=f"av_{_slug(p.get('name', ''))}_protocols.csv",
    )


def _webfilter_detail(p):
    _feature_set_badge(p.get("feature_set", "flow"))
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("URL Filter Table", p.get("urlfilter_name", p.get("urlfilter_table", "-")))
    c2.metric("Safe Search", p.get("safe_search", "-"))
    c3.metric("Override", p.get("override", "-"))
    c4.metric("Options", p.get("options", "-"))
    st.markdown(f"**Comment:** {p.get('comment', '-')}")

    _toggle("Block Invalid URLs", p.get("block_invalid_url", "disable"))
    st.markdown("")

    pslug = _slug(p.get("name", ""))
    pal = get_palette()

    url_entries = p.get("urlfilter_entries", [])
    if url_entries:
        st.divider()
        render_section_heading(
            f"Static URL Filter — {p.get('urlfilter_name', '')}",
            f"{len(url_entries)} entries",
        )
        blocked = [u for u in url_entries if u["Action"].lower() == "block"]
        allowed = [u for u in url_entries if u["Action"].lower() != "block"]
        if blocked:
            st.markdown(f"**Blocked URLs ({len(blocked)})**")

            def hl_block(row):
                return [f"background-color:{pal['row_disabled_bg']};color:{pal['text']}"] * len(row)

            _show_table(
                blocked,
                key=f"fg_sec_wf_blk_url_{pslug}",
                style_fn=hl_block,
                export_filename=f"wf_{pslug}_blocked_urls.csv",
            )
        if allowed:
            st.markdown(f"**Allowed / Exempt URLs ({len(allowed)})**")
            _show_table(
                allowed,
                key=f"fg_sec_wf_allow_url_{pslug}",
                export_filename=f"wf_{pslug}_allowed_urls.csv",
            )

    cats = p.get("categories", [])
    if cats:
        st.divider()
        blocked_cats = [c for c in cats if c["Action"].lower() == "block"]
        monitor_cats = [c for c in cats if c["Action"].lower() != "block"]
        if blocked_cats:
            st.markdown(f"**Blocked Categories ({len(blocked_cats)})**")
            _show_table(
                blocked_cats,
                key=f"fg_sec_wf_blk_cat_{pslug}",
                export_filename=f"wf_{pslug}_blocked_categories.csv",
            )
        if monitor_cats:
            st.markdown(f"**Monitored Categories ({len(monitor_cats)})**")
            _show_table(
                monitor_cats,
                key=f"fg_sec_wf_mon_cat_{pslug}",
                export_filename=f"wf_{pslug}_monitored_categories.csv",
            )
    else:
        st.info("No category filters configured.")


def _dnsfilter_detail(p):
    _feature_set_badge(p.get("feature_set", "flow"))
    c1, c2 = st.columns(2)
    c1.metric("Block Botnet", p.get("block_botnet", "-"))
    c2.metric("Safe Search", p.get("safe_search", "-"))
    st.markdown(f"**Comment:** {p.get('comment', '-')}")
    pslug = _slug(p.get("name", ""))
    cats = p.get("categories", [])
    if cats:
        blocked = [c for c in cats if c["Action"].lower() == "block"]
        monitor = [c for c in cats if c["Action"].lower() != "block"]
        if blocked:
            st.markdown(f"**Blocked ({len(blocked)})**")
            _show_table(
                blocked,
                key=f"fg_sec_dns_blk_{pslug}",
                export_filename=f"dns_{pslug}_blocked.csv",
            )
        if monitor:
            st.markdown(f"**Monitored ({len(monitor)})**")
            _show_table(
                monitor,
                key=f"fg_sec_dns_mon_{pslug}",
                export_filename=f"dns_{pslug}_monitored.csv",
            )
    else:
        st.info("No DNS category filters configured.")


def _appcontrol_detail(p):
    c1, c2, c3 = st.columns(3)
    c1.metric("Options", p.get("options", "-"))
    c2.metric("Deep Inspection", p.get("deep_inspection", "-"))
    c3.metric("Unknown App Action", p.get("unknown_action", "-"))
    st.markdown(f"**Comment:** {p.get('comment', '-')}")
    entries = p.get("entries", [])
    if entries:
        render_section_heading("Application & Filter Overrides")
        pal = get_palette()
        pass_bg, pass_fg = get_interface_category_colors()["subinterface"]

        def hl_action(row):
            action = str(row.get("Action", "")).lower()
            if action == "block":
                return [f"background-color:{pal['row_disabled_bg']};color:{pal['text']}"] * len(row)
            if action == "pass":
                return [f"background-color:{pass_bg};color:{pass_fg}"] * len(row)
            return [""] * len(row)

        pslug = _slug(p.get("name", ""))
        _show_table(
            entries,
            key=f"fg_sec_app_{pslug}",
            style_fn=hl_action,
            export_filename=f"appcontrol_{pslug}_entries.csv",
        )
    else:
        st.info("No entries configured.")


def _ips_detail(p):
    st.markdown(f"**Comment:** {p.get('comment', '-')}")
    st.markdown(f"**Block Malicious URL:** {p.get('block_malicious_url', '-')}")
    entries = p.get("entries", [])
    if entries:
        render_section_heading("IPS Entries")
        pslug = _slug(p.get("name", ""))
        _show_table(
            entries,
            key=f"fg_sec_ips_{pslug}",
            export_filename=f"ips_{pslug}_entries.csv",
        )
    else:
        st.info("No IPS entries configured.")


def _filefilter_detail(p):
    _feature_set_badge(p.get("feature_set", "flow"))
    st.markdown(f"**Comment:** {p.get('comment', '-')}")
    pslug = _slug(p.get("name", ""))
    _show_table(
        p.get("rules", []),
        "No file filter rules configured.",
        key=f"fg_sec_ff_{pslug}",
        export_filename=f"filefilter_{pslug}_rules.csv",
    )


def _emailfilter_detail(p):
    _feature_set_badge(p.get("feature_set", "flow"))
    c1, c2 = st.columns(2)
    c1.metric("Spam Filtering", p.get("spam_filtering", "-"))
    c2.metric("BWL Table", p.get("spam_bwl_table", "-"))
    st.markdown(f"**Comment:** {p.get('comment', '-')}")
    protos = p.get("protocols", [])
    if protos:
        st.markdown("**Protocol Settings:**")
        pslug = _slug(p.get("name", ""))
        _show_table(
            protos,
            key=f"fg_sec_ef_{pslug}",
            export_filename=f"emailfilter_{pslug}_protocols.csv",
        )
    else:
        st.info("No specific protocol settings — profiles use default filtering.")


def _voip_detail(p):
    st.markdown(f"**Comment:** {p.get('comment', '-')}")
    sip = p.get("sip", {})
    sccp = p.get("sccp", {})
    if sip:
        st.markdown("**SIP:**")
        c1, c2, c3 = st.columns(3)
        c1.metric("Status", sip.get("status", "-"))
        c2.metric("RTP", sip.get("rtp", "-"))
        c3.metric("Port", sip.get("port", "-"))
    if sccp:
        st.markdown("**SCCP:**")
        c1, c2 = st.columns(2)
        c1.metric("Status", sccp.get("status", "-"))
        c2.metric("Port", sccp.get("port", "-"))
    if not sip and not sccp:
        st.info("No SIP/SCCP configuration found.")


def _waf_detail(p):
    st.markdown(f"**Comment:** {p.get('comment', '-')}")
    pslug = _slug(p.get("name", ""))
    sigs = p.get("signatures", [])
    if sigs:
        st.markdown("**Signature Classes**")
        pal = get_palette()
        warn_bg, warn_fg = get_interface_category_colors()["ha"]

        def colour_sig(row):
            if str(row.get("Status", "")).lower() == "enable" and str(row.get("Action", "")).lower() == "block":
                return [f"background-color:{pal['row_disabled_bg']};color:{pal['text']}"] * len(row)
            if str(row.get("Status", "")).lower() == "enable":
                return [f"background-color:{warn_bg};color:{warn_fg}"] * len(row)
            return [f"color:{pal['text_muted']}"] * len(row)

        _show_table(
            sigs,
            key=f"fg_sec_waf_sigs_{pslug}",
            style_fn=colour_sig,
            export_filename=f"waf_{pslug}_signatures.csv",
        )
    disabled = p.get("disabled_sigs", "-")
    if disabled and disabled != "-":
        st.markdown(f"**Disabled Signatures:** `{disabled}`")
    constraints = p.get("constraints", [])
    if constraints:
        st.markdown("**Constraints**")
        _show_table(
            constraints,
            key=f"fg_sec_waf_constraints_{pslug}",
            export_filename=f"waf_{pslug}_constraints.csv",
        )


def _ssl_detail(p):
    c1, c2 = st.columns(2)
    c1.metric("CA Certificate", p.get("ca_cert", "-"))
    c2.metric("Untrusted CA Cert", p.get("untrusted_cert", "-"))
    st.markdown(f"**Comment:** {p.get('comment', '-')}")
    pslug = _slug(p.get("name", ""))
    _show_table(
        p.get("protocols", []),
        "No protocol configurations found.",
        key=f"fg_sec_ssl_{pslug}",
        export_filename=f"ssl_{pslug}_protocols.csv",
    )


def render_security(parser):
    tab = lazy_tabs(
        [
            "Antivirus",
            "Web Filter",
            "DNS Filter",
            "App Control",
            "IPS",
            "File Filter",
            "Email Filter",
            "VoIP",
            "WAF",
            "SSL Inspection",
            "Web Rating Overrides",
            "Web Profile Overrides",
        ],
        key="fg_sec_tab",
    )

    profile_tabs = {
        "Antivirus": ("Antivirus Profiles", parser.parse_antivirus, _av_detail, "av"),
        "Web Filter": ("Web Filter Profiles", parser.parse_webfilter, _webfilter_detail, "wf"),
        "DNS Filter": ("DNS Filter Profiles", parser.parse_dnsfilter, _dnsfilter_detail, "dns"),
        "App Control": ("Application Control Profiles", parser.parse_appcontrol, _appcontrol_detail, "app"),
        "IPS": ("IPS Sensor Profiles", parser.parse_ips, _ips_detail, "ips"),
        "File Filter": ("File Filter Profiles", parser.parse_filefilter, _filefilter_detail, "ff"),
        "Email Filter": ("Email Filter Profiles", parser.parse_emailfilter, _emailfilter_detail, "ef"),
        "VoIP": ("VoIP Profiles", parser.parse_voip, _voip_detail, "voip"),
        "WAF": ("Web Application Firewall Profiles", parser.parse_waf, _waf_detail, "waf"),
        "SSL Inspection": ("SSL Inspection Profiles", parser.parse_ssl_inspection, _ssl_detail, "ssl"),
    }

    if tab in profile_tabs:
        title, fetch_fn, detail_fn, key_prefix = profile_tabs[tab]
        _render_profile_section(title, fetch_fn(), detail_fn, key_prefix)

    elif tab == "Web Rating Overrides":
        render_section_heading("Web Rating Overrides")
        rows = parser.parse_web_rating_override()
        if not rows:
            st.info("No web rating overrides configured.")
        else:
            all_cats = sorted(set(r["Category Name"] for r in rows))
            selected = st.multiselect("Filter by Category", all_cats, default=all_cats, key="wro_filter")
            filtered = [r for r in rows if r["Category Name"] in selected]
            _show_table(
                filtered,
                "No entries match filter.",
                key="fg_sec_wro",
                export_filename="web_rating_overrides.csv",
            )

    elif tab == "Web Profile Overrides":
        render_section_heading("Web Profile Overrides")
        _show_table(
            parser.parse_web_profile_override(),
            "No web profile overrides configured.",
            key="fg_sec_wpo",
            export_filename="web_profile_overrides.csv",
        )
