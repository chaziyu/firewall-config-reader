"""
app.py  –  Firewall Config Reader
Unified dual-mode (Light / Dark) cybersecurity workbench UI
"""

import os
import time
import hashlib
from pathlib import Path

import streamlit as st

from views.ui_theme import (
    CachedParser,
    get_theme_mode,
    inject_css,
    render_auth_header,
    render_landing_hero,
    render_loaded_file_badge,
    render_sidebar_brand,
    render_sidebar_label,
    render_source_card,
    set_theme_mode,
)

# ── Page config must be FIRST ────────────────────────────────────────────────
st.set_page_config(
    page_title="Firewall Config Reader",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

UNIFIED_SECTIONS = [
    "Overview",
    "Interfaces",
    "Network",
    "Policies",
    "Objects & Security",
    "VPN & Remote Access",
    "Users & Auth",
    "System & Logging",
]

TSF_SECTIONS = [
    "File Explorer",
    "Smart Search",
    "Health Check",
    "Log Analyzer",
    "Evidence & TAC Bundle",
]


def _hash(pw: str) -> str:
    return hashlib.sha256(pw.encode()).hexdigest()


def require_auth():
    """Simple password gate — set FW_PASSWORD env var to enable."""
    pw_required = os.environ.get("FW_PASSWORD", "")
    if not pw_required:
        return True  # No password set → open access (localhost dev)

    if st.session_state.get("authenticated"):
        return True

    render_auth_header()

    pw = st.text_input(
        "Password", type="password", key="auth_pw", placeholder="Enter access password"
    )
    if st.button("Sign In", width="stretch"):
        if _hash(pw) == _hash(pw_required):
            st.session_state.authenticated = True
            st.rerun()
        else:
            st.error("❌ Incorrect password.")
            time.sleep(1)  # Brute-force delay
    return False


def _unload_active_session():
    """Clear active config or TSF session state cleanly."""
    tsf_id = st.session_state.get("tsf_session_id")
    if tsf_id:
        from tsf.extractor import cleanup_session
        from tsf.indexer import drop_index

        cleanup_session(tsf_id)
        drop_index(tsf_id)

    for k in [
        "parsed_data",
        "raw_content",
        "content_hash",
        "filename",
        "vendor",
        "active_section",
        "pa_section",
        "fg_section",
        "tsf_session_id",
        "tsf_filename",
        "tsf_open_dirs",
        "tsf_open_file",
        "tsf_preview",
        "tsf_page",
        "tsf_jump_line",
        "tsf_search_q",
        "tsf_search_mode",
        "tsf_fn_results",
        "tsf_ct_results",
        "tsf_section",
        "tsf_pending_section",
        "tsf_health_mode",
        "tsf_health_result",
        "tsf_health_report_cache",
        "smart_result",
        "smart_root",
        "review_events",
        "review_root",
        "readable_result",
        "readable_root",
        "log_report",
        "sanitizer_result",
        "sanitizer_use_loaded",
        "sanitizer_file_uploader",
        "workspace_mode_select",
        "workspace_mode_radio",
    ]:
        st.session_state.pop(k, None)


WORKSPACE_MODES = [
    "Configuration Reader / TSF",
    "Configuration Comparison",
    "Configuration Sanitizer",
    "Log Analyzer",
]


def render_sidebar(
    vendor: str | None = None,
    section_options: list[str] | None = None,
    section_key: str = "section_nav",
) -> tuple[str, str | None]:
    """Render unified sidebar with sticky brand, adaptive workspace selector, compact file card, and section nav."""
    selected_section: str | None = None
    st.session_state.setdefault("workspace_mode", WORKSPACE_MODES[0])
    if st.session_state["workspace_mode"] not in WORKSPACE_MODES:
        st.session_state["workspace_mode"] = WORKSPACE_MODES[0]
    mode_idx = WORKSPACE_MODES.index(st.session_state["workspace_mode"])

    with st.sidebar:
        render_sidebar_brand()

        render_sidebar_label("Workspace")
        if vendor:
            mode = st.selectbox(
                "Workspace",
                WORKSPACE_MODES,
                index=mode_idx,
                key="workspace_mode_select",
                label_visibility="collapsed",
            )
        else:
            mode = st.radio(
                "Workspace",
                WORKSPACE_MODES,
                index=mode_idx,
                key="workspace_mode_radio",
                label_visibility="collapsed",
            )
        st.session_state["workspace_mode"] = mode

        def _render_theme_toggle() -> None:
            current_mode = get_theme_mode()
            toggle_label = (
                "Switch to dark mode"
                if current_mode == "light"
                else "Switch to light mode"
            )
            if st.button(
                toggle_label,
                key="sidebar_theme_toggle",
                width="stretch",
            ):
                set_theme_mode("dark" if current_mode == "light" else "light")
                st.rerun()

        def _render_update_check() -> None:
            try:
                from desktop_updates import (
                    download_and_launch_update,
                    get_latest_release_info,
                )
            except ImportError:
                from installer.desktop_updates import (
                    download_and_launch_update,
                    get_latest_release_info,
                )

            app_root = Path(__file__).resolve().parent
            if st.button(
                "Check for updates",
                key="sidebar_update_check_btn",
                width="stretch",
            ):
                if not (app_root / "build_version.txt").is_file():
                    st.session_state["update_check_status"] = ("dev", None, None)
                else:
                    info = get_latest_release_info(app_root)
                    if info:
                        st.session_state["update_check_status"] = (
                            "available",
                            info[0],
                            info[1],
                        )
                    else:
                        st.session_state["update_check_status"] = (
                            "latest",
                            None,
                            None,
                        )

            status = st.session_state.get("update_check_status")
            if not status:
                return
            kind, tag, download_url = status
            if kind == "available" and tag and download_url:
                if st.button(
                    f"Install update ({tag[:11]})",
                    key="sidebar_install_update_btn",
                    width="stretch",
                    type="primary",
                ):
                    launched = download_and_launch_update(download_url)
                    st.session_state["update_check_status"] = (
                        "launched" if launched else "opened",
                        tag,
                        download_url,
                    )
                    st.rerun()
            elif kind == "launched":
                st.caption("Installer started. Close app to finish updating.")
            elif kind == "opened":
                st.caption("Opened release page in browser.")
            elif kind == "latest":
                st.caption("You are on the latest version.")
            elif kind == "dev":
                st.caption("Running from source (no packaged build version).")

        if vendor and mode == "Configuration Reader / TSF":
            is_tsf = vendor == "TSF"
            display_name = (
                st.session_state.get("tsf_filename", "package.zip")
                if is_tsf
                else st.session_state.get("filename", "config")
            )
            btn_label = "New Upload" if is_tsf else "New Config"

            render_loaded_file_badge(
                vendor, display_name, _vendor_sidebar_icon_b64(vendor)
            )

            if section_options:
                render_sidebar_label("Sections")
                selected_section = st.radio(
                    "Sections",
                    section_options,
                    key=section_key,
                    label_visibility="collapsed",
                )

            with st.container(key="sidebar_footer"):
                if st.button(btn_label, key="sidebar_unload_btn", width="stretch"):
                    _unload_active_session()
                    st.rerun()
                _render_theme_toggle()
                _render_update_check()
        else:
            has_sanitizer_output = (
                mode == "Configuration Sanitizer"
                and bool(st.session_state.get("sanitizer_result"))
            )
            with st.container(key="sidebar_footer"):
                if vendor or has_sanitizer_output:
                    btn_label = "New Upload" if vendor == "TSF" else "New Config"
                    if st.button(btn_label, key="sidebar_unload_btn", width="stretch"):
                        _unload_active_session()
                        st.rerun()
                else:
                    st.caption("Use authorized, sanitized files only.")
                _render_theme_toggle()
                _render_update_check()

    return mode, selected_section


@st.cache_data(show_spinner=False)
def _load_vendor_logo_b64(mark: str) -> str | None:
    import base64

    filename = {"PA": "paloalto_logo.png", "FG": "fortigate_logo.png"}.get(mark)
    if not filename:
        return None
    path = Path(__file__).resolve().parent / "assets" / filename
    try:
        return base64.b64encode(path.read_bytes()).decode("ascii")
    except OSError:
        return None


def _vendor_sidebar_icon_b64(vendor: str) -> str | None:
    mark = {"Palo Alto": "PA", "FortiGate": "FG"}.get(vendor, "")
    return _load_vendor_logo_b64(mark) if mark else None


def render_landing():
    render_landing_hero()
    for col, (mark, name, description, formats) in zip(
        st.columns(3),
        [
            ("PA", "Palo Alto Networks", "Policies, objects, network and device settings", ".xml"),
            ("FG", "FortiGate", "Interfaces, policies, VPN and system settings", ".conf / .txt"),
            ("TS", "Technical support file", "File explorer, health checks and diagnostic evidence", ".zip / .tar / .tgz / .tar.gz"),
        ],
    ):
        with col:
            render_source_card(
                mark,
                name,
                description,
                formats,
                logo_b64=_load_vendor_logo_b64(mark),
            )
    # NOTE: type= is intentionally omitted. Streamlit's MIME whitelist
    # rejects legitimate ZIP variants (application/x-compressed,
    # application/x-zip-compressed, octet-stream, etc.) that browsers
    # send for .zip files depending on OS. We do our own extension +
    # content validation inside sanitize_upload() / tsf/extractor.py.
    uploaded = st.file_uploader(
        "Drag & drop a config file or TSF archive (.zip / .tar / .tgz / .tar.gz) here, or click to browse",
        help=(
            "Config files: Palo Alto .xml | FortiGate .conf / .txt  (max 50 MB)\n"
            "TSF packages: .zip / .tar / .tgz / .tar.gz  (max 500 MB)"
        ),
        label_visibility="visible",
    )

    if uploaded is None:
        st.caption("Configuration limit: 50 MB · TSF archive limit: 500 MB. Use authorized, sanitized files.")

    return uploaded


# ── Security: sanitize file content ──────────────────────────────────────────
def sanitize_upload(uploaded_file) -> bytes | None:
    """
    Basic security checks on uploaded file:
    - Size limit (50 MB for config files, 500 MB for TSF ZIP archives)
    - Extension whitelist
    - No executable signatures (config files only — ZIP archives are binary
      by nature and are instead validated by tsf/extractor.py)
    """
    MAX_CONFIG_MB = 50
    MAX_TSF_MB = 500
    ALLOWED_CONFIG_EXTS = {".xml", ".conf", ".txt"}
    ALLOWED_TSF_EXTS = {".zip", ".tar", ".tgz", ".tar.gz"}

    name = uploaded_file.name.lower()
    ext = Path(name).suffix
    is_tsf = name.endswith((".zip", ".tar", ".tgz", ".tar.gz"))

    if ext not in ALLOWED_CONFIG_EXTS and not is_tsf:
        st.error(
            f"❌ File type `{ext}` not allowed. "
            f"Use: {', '.join(sorted(ALLOWED_CONFIG_EXTS | ALLOWED_TSF_EXTS))}"
        )
        return None

    content = uploaded_file.read()

    size_limit_mb = MAX_TSF_MB if is_tsf else MAX_CONFIG_MB
    if len(content) > size_limit_mb * 1024 * 1024:
        kind = "TSF archive" if is_tsf else "File"
        st.error(f"❌ {kind} exceeds {size_limit_mb} MB limit.")
        return None

    if not is_tsf:
        FORBIDDEN_SIGS = [
            b"<script",  # XSS in XML
            b"<?php",  # PHP injection
            b"#!/",  # Shell scripts
            b"\x4d\x5a",  # PE executable (MZ)
            b"\x7fELF",  # ELF executable
        ]

        content_lower = content[:512].lower()
        for sig in FORBIDDEN_SIGS:
            if sig in content_lower:
                st.error("❌ File content failed security check.")
                return None

    return content


@st.cache_resource(show_spinner=False, max_entries=8)
def _get_pa_parsers(content_hash: str, _content: bytes) -> dict[str, CachedParser]:
    """Parse Palo Alto XML once per file hash and wrap section parsers with memoization."""
    import xml.etree.ElementTree as ET
    from parsers.palo_dashboard import PaloDashboardParser
    from parsers.palo_policies import PaloPoliciesParser
    from parsers.palo_objects import PaloObjectsParser
    from parsers.palo_network import PaloNetworkParser
    from parsers.palo_device import PaloDeviceParser

    root = ET.fromstring(_content.lstrip(b"\xef\xbb\xbf"))
    return {
        "Dashboard": CachedParser(PaloDashboardParser(root)),
        "Policies": CachedParser(PaloPoliciesParser(root)),
        "Objects": CachedParser(PaloObjectsParser(root)),
        "Network": CachedParser(PaloNetworkParser(root)),
        "Device": CachedParser(PaloDeviceParser(root)),
    }


@st.cache_resource(show_spinner=False, max_entries=8)
def _get_fg_parser(content_hash: str, _content: bytes) -> CachedParser:
    """Decode and wrap FortiGateParser once per file hash."""
    from parsers.fortigate import FortiGateParser

    text = _content.decode("utf-8", errors="replace")
    return CachedParser(FortiGateParser(text))


# ── Main app ──────────────────────────────────────────────────────────────────
def main():
    inject_css()

    if not require_auth():
        return

    if st.query_params.get("reset") == "1":
        _unload_active_session()
        st.session_state["workspace_mode"] = WORKSPACE_MODES[0]
        st.query_params.pop("reset", None)
        st.rerun()

    has_config = "parsed_data" in st.session_state
    has_tsf = "tsf_session_id" in st.session_state
    vendor = st.session_state.get("vendor") if (has_config or has_tsf) else None

    section_options: list[str] | None = None
    section_key = "active_section"
    if has_tsf:
        pending_tsf_sec = st.session_state.pop("tsf_pending_section", None)
        if pending_tsf_sec in TSF_SECTIONS:
            st.session_state["tsf_section"] = pending_tsf_sec
        elif st.session_state.get("tsf_section") not in TSF_SECTIONS:
            st.session_state["tsf_section"] = TSF_SECTIONS[0]
        section_options = TSF_SECTIONS
        section_key = "tsf_section"
    elif has_config:
        section_options = UNIFIED_SECTIONS

    mode, selected_section = render_sidebar(
        vendor=vendor,
        section_options=section_options,
        section_key=section_key,
    )

    if mode == "Log Analyzer":
        from views.readable_logs import render

        render()
        return

    if mode == "Configuration Comparison":
        from views.config_compare import render_comparison

        render_comparison(sanitize_upload)
        return

    if mode == "Configuration Sanitizer":
        from views.sanitizer_view import render_sanitizer

        render_sanitizer(sanitize_upload)
        return

    if not has_config and not has_tsf:
        uploaded = render_landing()

        if uploaded:
            content = sanitize_upload(uploaded)
            if content:
                name_lower = uploaded.name.lower()

                if name_lower.endswith((".zip", ".tar", ".tgz", ".tar.gz")):
                    _handle_tsf_upload(content, uploaded.name)
                else:
                    content_hash = hashlib.sha256(content).hexdigest()
                    vendor_name = (
                        "Palo Alto" if name_lower.endswith(".xml") else "FortiGate"
                    )
                    try:
                        with st.spinner(f"Parsing `{uploaded.name}`…"):
                            if vendor_name == "Palo Alto":
                                _get_pa_parsers(content_hash, content)
                            else:
                                _get_fg_parser(content_hash, content)
                    except Exception as e:
                        st.error(f"❌ Error parsing config: {e}")
                        import traceback

                        with st.expander("🔍 Error details"):
                            st.code(traceback.format_exc())
                        return

                    st.session_state.raw_content = content
                    st.session_state.content_hash = content_hash
                    st.session_state.filename = uploaded.name
                    st.session_state.vendor = vendor_name
                    st.session_state.parsed_data = True
                    st.rerun()
        return

    if has_tsf:
        _render_tsf_session(selected_section)
        return

    # ── Config viewer flow (sidebar-driven section routing) ─────────────────
    try:
        content = st.session_state.raw_content
        content_hash = st.session_state.get("content_hash")
        if not content_hash:
            content_hash = hashlib.sha256(content).hexdigest()
            st.session_state.content_hash = content_hash

        section = selected_section or UNIFIED_SECTIONS[0]

        if vendor == "Palo Alto":
            parsers = _get_pa_parsers(content_hash, content)

            if section == "Overview":
                from views.overview_view import render_pa_overview
                render_pa_overview(
                    parsers["Dashboard"],
                    device_parser=parsers["Device"],
                    network_parser=parsers["Network"],
                    policies_parser=parsers["Policies"],
                    objects_parser=parsers["Objects"],
                )
            elif section == "Interfaces":
                from views.palo_network_views import render_pa_interfaces_section
                render_pa_interfaces_section(parsers["Network"])
            elif section == "Network":
                from views.palo_network_views import render_pa_network_unified
                render_pa_network_unified(parsers["Network"])
            elif section == "Policies":
                from views.palo_policies_views import render_pa_policies
                render_pa_policies(parsers["Policies"])
            elif section == "Objects & Security":
                from views.palo_objects_views import render_pa_objects
                render_pa_objects(parsers["Objects"])
            elif section == "VPN & Remote Access":
                from views.palo_network_views import render_pa_vpn_section
                render_pa_vpn_section(parsers["Network"])
            elif section == "Users & Auth":
                from views.palo_device_views import render_pa_users_auth
                render_pa_users_auth(parsers["Device"])
            elif section == "System & Logging":
                from views.palo_device_views import render_pa_system_logging
                render_pa_system_logging(parsers["Device"])

        else:  # FortiGate
            fg = _get_fg_parser(content_hash, content)

            if section == "Overview":
                from views.overview_view import render_fg_overview
                render_fg_overview(fg)
            elif section == "Interfaces":
                from views.interface_view import render_interfaces
                render_interfaces(fg.parse_interfaces(), "FortiGate")
            elif section == "Network":
                from views.network_view import render_fg_network_unified
                render_fg_network_unified(fg)
            elif section == "Policies":
                from views.policy_objects_view import render_fg_policies
                render_fg_policies(fg)
            elif section == "Objects & Security":
                from views.policy_objects_view import render_fg_objects_security
                render_fg_objects_security(fg)
            elif section == "VPN & Remote Access":
                from views.vpn_view import render_vpn
                render_vpn(fg)
            elif section == "Users & Auth":
                from views.user_view import render_user_auth
                render_user_auth(fg)
            elif section == "System & Logging":
                from views.system_view import render_fg_system_logging
                render_fg_system_logging(fg)

    except Exception as e:
        st.error(f"❌ Error loading config: {e}")
        import traceback

        with st.expander("🔍 Error details"):
            st.code(traceback.format_exc())


# ── TSF upload / extraction / routing ─────────────────────────────────────────
def _handle_tsf_upload(zip_bytes: bytes, filename: str):
    """Validate + extract a TSF archive, build index, and open TSF Explorer."""
    from tsf.extractor import cleanup_old_sessions, validate_and_extract
    from tsf.indexer import build_file_index, start_content_indexing

    st.info("📦 TSF package detected. Preparing analysis environment…")

    progress_bar = st.progress(0, text="Starting extraction…")

    def _on_progress(frac: float, msg: str):
        progress_bar.progress(min(1.0, max(0.0, frac)), text=f"⚙️ {msg}")

    cleanup_old_sessions(max_age_hours=6)

    result = validate_and_extract(zip_bytes, progress_cb=_on_progress, filename=filename)
    progress_bar.empty()

    if not result.success:
        st.error(f"❌ TSF extraction failed: {result.error}")
        return

    if result.skipped:
        with st.expander(f"⚠️ {len(result.skipped)} item(s) skipped during extraction"):
            st.code("\n".join(result.skipped[:200]))
            if len(result.skipped) > 200:
                st.caption(f"…and {len(result.skipped) - 200} more.")

    with st.spinner("Indexing directory structure…"):
        build_file_index(result.session_id, result.session_path)

    start_content_indexing(result.session_id)

    st.session_state.tsf_session_id = result.session_id
    st.session_state.tsf_filename = filename
    st.session_state.vendor = "TSF"
    st.session_state.filename = "TSF Package"

    st.success(f"✅ Extracted {result.total_files:,} files. Opening TSF Explorer…")
    st.rerun()


def _render_tsf_session(selected_section: str | None = None):
    """Render the TSF Explorer page once a TSF session is active."""
    from tsf.extractor import get_session_path
    from tsf.indexer import get_index
    from views.tsf_explorer import render_tsf_explorer

    session_id = st.session_state.tsf_session_id
    session_path = get_session_path(session_id)
    if session_path is None:
        st.error(
            "❌ This TSF session has expired or was cleaned up. "
            "Please upload the package again."
        )
        return

    index_state = get_index(session_id)
    if index_state is None:
        st.error(
            "❌ Index not found for this session. Please upload the package again."
        )
        return

    try:
        render_tsf_explorer(
            index_state, selected_section=selected_section or TSF_SECTIONS[0]
        )
    except Exception as e:
        st.error(f"❌ Error rendering TSF Explorer: {e}")
        import traceback

        with st.expander("🔍 Error details"):
            st.code(traceback.format_exc())


if __name__ == "__main__":
    main()
