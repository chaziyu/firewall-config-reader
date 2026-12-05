"""Configuration Sanitizer workspace view."""

from __future__ import annotations

import difflib
import hashlib
import json
from pathlib import Path

import streamlit as st

from utils.sanitizer import SanitizeOptions, SanitizeResult, sanitize_config
from views.table_utils import st_table
from views.ui_theme import render_section_heading, render_status_card

_MODE_SECRETS = "Secrets Only (Internal Troubleshooting)"
_MODE_FULL = "Full Anonymization (Project & Knowledge Sharing)"
_MAX_PREVIEW_LINES = 400
_MAX_DIFF_SCAN_LINES = 3000


def _decode_bytes(raw: bytes) -> str:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1", errors="replace")


def _sanitized_filename(original_name: str, vendor: str) -> str:
    p = Path(original_name or ("config.xml" if vendor == "Palo Alto" else "config.conf"))
    ext = p.suffix or (".xml" if vendor == "Palo Alto" else ".conf")
    return f"{p.stem}_sanitized{ext}"


def _build_preview_bundle(
    original_text: str,
    result: SanitizeResult,
    orig_filename: str,
) -> dict:
    """Precompute capped diff, sanitized preview, and redaction table rows once."""
    out_filename = _sanitized_filename(orig_filename, result.vendor)

    orig_lines = original_text.splitlines()
    san_lines = result.sanitized_text.splitlines()
    total_san_lines = len(san_lines)

    truncated_scan = (
        len(orig_lines) > _MAX_DIFF_SCAN_LINES or total_san_lines > _MAX_DIFF_SCAN_LINES
    )
    diff_iter = difflib.unified_diff(
        orig_lines[:_MAX_DIFF_SCAN_LINES],
        san_lines[:_MAX_DIFF_SCAN_LINES],
        fromfile=orig_filename or "original",
        tofile=out_filename,
        lineterm="",
    )
    diff_lines: list[str] = []
    more_diff = False
    for line in diff_iter:
        if len(diff_lines) >= _MAX_PREVIEW_LINES:
            more_diff = True
            break
        diff_lines.append(line)

    diff_note = ""
    if more_diff or truncated_scan:
        diff_note = (
            f"Showing first {len(diff_lines)} diff lines"
            + (f" (scanned first {_MAX_DIFF_SCAN_LINES:,} lines)" if truncated_scan else "")
            + ". Download the sanitized file for full output."
        )

    preview_lines = san_lines[:_MAX_PREVIEW_LINES]
    preview_note = (
        f"Showing first {_MAX_PREVIEW_LINES} of {total_san_lines:,} lines."
        if total_san_lines > _MAX_PREVIEW_LINES
        else ""
    )

    map_rows = [
        {
            "Category": category.replace("_", " ").title(),
            "Original": orig,
            "Replacement": repl,
        }
        for category, pairs in result.mapping.items()
        for orig, repl in pairs.items()
    ]

    return {
        "result": result,
        "out_filename": out_filename,
        "diff_text": "\n".join(diff_lines),
        "diff_note": diff_note,
        "preview_text": "\n".join(preview_lines),
        "preview_note": preview_note,
        "map_rows": map_rows,
    }


@st.fragment
def _render_sanitizer_preview(saved: dict) -> None:
    """Render Diff / Sanitized / Redaction Map tabs inside an isolated fragment."""
    result: SanitizeResult = saved["result"]
    out_filename: str = saved["out_filename"]

    active_tab = st.radio(
        "Sanitizer output view",
        ["Diff Preview", "Sanitized Preview", "Redaction Map"],
        horizontal=True,
        label_visibility="collapsed",
        key="sanitizer_output_tab",
    )

    if active_tab == "Diff Preview":
        diff_text = saved["diff_text"]
        if not diff_text:
            st.info("No differences detected (no matching items to redact).")
        else:
            if saved["diff_note"]:
                st.caption(saved["diff_note"])
            st.code(diff_text, language="diff")

    elif active_tab == "Sanitized Preview":
        if saved["preview_note"]:
            st.caption(saved["preview_note"])
        lang = "xml" if result.vendor == "Palo Alto" else "text"
        st.code(saved["preview_text"], language=lang)

    else:
        map_rows = saved["map_rows"]
        if not map_rows:
            st.info(
                "No reversible identifier mappings recorded (Secrets Only mode uses one-way redaction)."
            )
        else:
            st_table(
                map_rows,
                key="sanitizer_mapping_table",
                export_filename=f"{Path(out_filename).stem}_redaction_map.csv",
                use_fragment=False,
            )


def render_sanitizer(sanitize_upload_fn) -> None:
    """Render the two-mode Configuration Sanitizer workspace."""
    render_section_heading(
        "Configuration Sanitizer",
        "In-memory redaction for FortiGate (.conf / .txt) and Palo Alto (.xml) backups",
    )

    loaded_bytes = st.session_state.get("raw_content")
    loaded_name = st.session_state.get("filename") or ""
    has_loaded = bool(loaded_bytes) and isinstance(loaded_bytes, (bytes, bytearray))

    use_loaded = False
    if has_loaded:
        use_loaded = st.checkbox(
            f"Use currently loaded configuration ({loaded_name})",
            value=True,
            key="sanitizer_use_loaded",
        )

    uploaded = None
    if not use_loaded:
        uploaded = st.file_uploader(
            "Upload configuration file (.conf, .txt, .xml)",
            type=["conf", "txt", "xml"],
            key="sanitizer_file_uploader",
        )

    selected_label = st.radio(
        "Sanitization Mode",
        [_MODE_SECRETS, _MODE_FULL],
        key="sanitizer_mode_radio",
        horizontal=True,
    )
    is_full = selected_label == _MODE_FULL

    if is_full:
        st.caption(
            "Full Anonymization: scrubs all secrets plus hostnames, serials, FQDNs/emails, "
            "custom usernames, comments, custom keywords, and deterministically maps public IPs "
            "while preserving subnet relationships for project sharing or documentation."
        )
        c1, c2 = st.columns(2)
        with c1:
            shift_private = st.checkbox(
                "Also shift private RFC 1918 IPs (10.x / 172.16–31.x / 192.168.x)",
                value=False,
                key="sanitizer_shift_private",
            )
        with c2:
            mask_comments = st.checkbox(
                "Redact comments & descriptions",
                value=True,
                key="sanitizer_mask_comments",
            )
        kw_raw = st.text_input(
            "Custom customer / site keywords (comma-separated)",
            placeholder="e.g. Acme, Contoso, KL-HQ",
            key="sanitizer_custom_keywords",
        )
        keywords = tuple(k.strip() for k in kw_raw.split(",") if k.strip())
    else:
        st.caption(
            "Secrets Only: scrubs passwords, hashes, VPN PSKs, private keys, certificates, "
            "SNMP communities, and API keys while keeping all IPs, hostnames, and rules real "
            "for internal troubleshooting."
        )
        shift_private = False
        mask_comments = False
        keywords = ()

    if st.button("Sanitize Configuration", type="primary", key="sanitizer_run_btn"):
        source_text: str | None = None
        source_name = ""
        if use_loaded and has_loaded:
            source_text = _decode_bytes(bytes(loaded_bytes))
            source_name = loaded_name
        elif uploaded is not None:
            raw = sanitize_upload_fn(uploaded)
            if raw:
                source_text = _decode_bytes(raw)
                source_name = uploaded.name

        if not source_text:
            st.warning("Upload a configuration file or load one in the Reader first.")
        else:
            opts = SanitizeOptions(
                mode="full_anonymize" if is_full else "secrets_only",
                shift_private_ips=shift_private,
                mask_comments=mask_comments,
                custom_keywords=keywords,
            )
            try:
                result = sanitize_config(source_text, opts, filename=source_name)
                st.session_state["sanitizer_result"] = _build_preview_bundle(
                    source_text, result, source_name
                )
            except Exception as exc:
                st.error(f"Sanitization failed: {exc}")

    saved = st.session_state.get("sanitizer_result")
    if not saved:
        return

    result: SanitizeResult = saved["result"]
    out_filename: str = saved["out_filename"]

    st.divider()

    if result.parser_valid and not result.warnings:
        render_status_card(
            f"Sanitization Complete — {result.vendor} ({'Full Anonymization' if result.mode == 'full_anonymize' else 'Secrets Only'})",
            "Post-sanitization leak scan clean and parser structure verified.",
            tone="allow",
        )
    else:
        detail = " ".join(result.warnings) if result.warnings else "Parser validation failed."
        render_status_card(
            "Sanitization Complete with Warnings",
            detail,
            tone="warn",
        )

    counts = result.counts
    m1, m2, m3, m4, m5 = st.columns(5)
    m1.metric("Secrets Redacted", counts.get("secrets", 0))
    m2.metric("Certs / Keys", counts.get("certificates", 0))
    m3.metric("Public IPs Mapped", counts.get("public_ips", 0))
    m4.metric(
        "Hostnames / Domains",
        counts.get("hostnames", 0) + counts.get("domains", 0) + counts.get("serials", 0),
    )
    m5.metric(
        "Comments / Keywords",
        counts.get("comments", 0) + counts.get("keywords", 0),
    )

    b1, b2, b3 = st.columns(3)
    with b1:
        st.download_button(
            "Download Sanitized Config",
            data=lambda _t=result.sanitized_text: _t.encode("utf-8"),
            file_name=out_filename,
            mime="text/plain",
            key="sanitizer_download_cfg",
            on_click="ignore",
            width="stretch",
        )
    with b2:
        if result.mapping:
            st.download_button(
                "Download Redaction Map (.json)",
                data=lambda _m=result.mapping: json.dumps(_m, indent=2).encode("utf-8"),
                file_name=f"{Path(out_filename).stem}_redaction_map.json",
                mime="application/json",
                key="sanitizer_download_map",
                on_click="ignore",
                width="stretch",
            )
    with b3:
        if st.button(
            "Open Sanitized Config in Reader",
            key="sanitizer_open_reader",
            width="stretch",
        ):
            out_bytes = result.sanitized_text.encode("utf-8")
            st.session_state["raw_content"] = out_bytes
            st.session_state["content_hash"] = hashlib.sha256(out_bytes).hexdigest()
            st.session_state["vendor"] = result.vendor
            st.session_state["filename"] = out_filename
            st.session_state["parsed_data"] = True
            st.session_state["tsf_ready"] = False
            st.session_state["workspace_mode"] = "Configuration Reader / TSF"
            st.session_state["active_section"] = "Overview"
            st.rerun()

    _render_sanitizer_preview(saved)
