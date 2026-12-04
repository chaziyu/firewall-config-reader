"""Palo Alto Objects view - extended."""

import streamlit as st
import pandas as pd
from parsers.palo_objects import PaloObjectsParser
from views.table_utils import st_table
from views.ui_theme import (
    get_palette,
    get_theme_mode,
    lazy_tabs,
    render_badge,
    render_section_heading,
)


def _show(
    rows,
    key=None,
    empty="Not configured.",
    export_filename=None,
    style_fn=None,
    caption="",
):
    if not rows:
        st.info(empty)
        return

    st_table(
        rows,
        key=key or f"tbl_{abs(hash(str(rows)[:50]))}",
        style_fn=style_fn,
        caption=caption,
        export_filename=export_filename or f"{key or 'export'}.csv",
    )


def _badge(val, color="#2980b9"):
    return render_badge(val, "info")


def _section(title, icon=""):
    render_section_heading(title)


def _row_tone(tone: str) -> str:
    pal = get_palette()
    is_dark = get_theme_mode() == "dark"
    if tone == "danger":
        return f"background-color:{pal['row_disabled_bg']};color:{pal['text']}"
    if tone == "warn":
        return f"background-color:#3d2f18;color:{pal['text']}" if is_dark else "background-color:#fef3e2;color:#1c1829"
    if tone == "allow":
        return f"background-color:#193524;color:{pal['text']}" if is_dark else "background-color:#e8f8f0;color:#1c1829"
    if tone == "info":
        return f"background-color:#1b2c44;color:{pal['text']}" if is_dark else "background-color:#eaf4fb;color:#1c1829"
    if tone == "purple":
        return f"background-color:{pal['row_panorama_bg']};color:{pal['row_panorama_fg']}"
    return ""


def render_pa_objects(parser: PaloObjectsParser):
    tab = lazy_tabs(
        [
            "Addresses",
            "Services",
            "Tags",
            "Regions",
            "Dynamic User Groups",
            "Devices",
            "GlobalProtect HIP",
            "External Dynamic Lists",
            "Custom Objects",
            "Security Profiles",
            "Log Forwarding",
            "Authentication",
            "Decryption Profiles",
            "SD-WAN Link Mgmt",
            "Schedules",
        ],
        key="pa_obj_tab",
    )

    # ── Addresses ─────────────────────────────────────────────────
    if tab == "Addresses":
        addr_tab = lazy_tabs(
            ["Addresses", "Address Groups", "Application Groups"],
            key="pa_obj_addr_sub",
        )
        if addr_tab == "Addresses":
            rows = parser.get_addresses()
            if rows:
                df = pd.DataFrame(rows)
                col_f = st.selectbox(
                    "Filter by Type",
                    ["All"] + sorted(df["Type"].unique().tolist()),
                    key="addr_type",
                )
                if col_f != "All":
                    df = df[df["Type"] == col_f]
                st_table(
                    df,
                    key="pa_addresses",
                    export_filename="pa_addresses.csv",
                    caption=f"Total: {len(rows)}",
                )
            else:
                st.info("No addresses configured.")
        elif addr_tab == "Address Groups":
            _show(
                parser.get_address_groups(),
                key="pa_address_groups",
                export_filename="pa_address_groups.csv",
            )
        elif addr_tab == "Application Groups":
            _show(
                parser.get_application_groups(),
                key="pa_application_groups",
                export_filename="pa_application_groups.csv",
            )

    # ── Services ──────────────────────────────────────────────────
    elif tab == "Services":
        svc_tab = lazy_tabs(["Services", "Service Groups"], key="pa_obj_svc_sub")
        if svc_tab == "Services":
            rows = parser.get_services()
            if rows:
                df = pd.DataFrame(rows)
                search = st.text_input("Search service name", key="svc_search")
                if search:
                    df = df[df["Name"].str.contains(search, case=False, na=False)]
                st_table(
                    df,
                    key="pa_services",
                    export_filename="pa_services.csv",
                    caption=f"Showing {len(df)} of {len(rows)} services",
                )
            else:
                st.info("No services configured.")
        elif svc_tab == "Service Groups":
            _show(
                parser.get_service_groups(),
                key="pa_service_groups",
                export_filename="pa_service_groups.csv",
            )

    # ── Tags ──────────────────────────────────────────────────────
    elif tab == "Tags":
        _show(parser.get_tags(), key="pa_tags", export_filename="pa_tags.csv")

    # ── Regions ───────────────────────────────────────────────────
    elif tab == "Regions":
        _show(
            parser.get_regions(),
            key="pa_regions",
            empty="No regions configured.",
            export_filename="pa_regions.csv",
        )

    # ── Dynamic User Groups ───────────────────────────────────────
    elif tab == "Dynamic User Groups":
        _show(
            parser.get_dynamic_user_groups(),
            key="pa_dynamic_groups",
            empty="No dynamic user groups configured.",
            export_filename="pa_dynamic_groups.csv",
        )

    # ── Devices ───────────────────────────────────────────────────
    elif tab == "Devices":
        _show(
            parser.get_devices(),
            key="pa_devices",
            empty="No device objects configured.",
            export_filename="pa_devices.csv",
        )

    # ── GlobalProtect HIP ─────────────────────────────────────────
    elif tab == "GlobalProtect HIP":
        render_section_heading("HIP Objects")
        _show(
            parser.get_hip_objects(),
            key="pa_hip_objects",
            empty="No HIP objects configured.",
            export_filename="pa_hip_objects.csv",
        )
        render_section_heading("HIP Profiles")
        _show(
            parser.get_hip_profiles(),
            key="pa_hip_profiles",
            empty="No HIP profiles configured.",
            export_filename="pa_hip_profiles.csv",
        )

    # ── External Dynamic Lists ────────────────────────────────────
    elif tab == "External Dynamic Lists":
        rows = parser.get_external_dynamic_lists()
        if rows:
            df = pd.DataFrame(rows)
            if "Type" in df.columns:
                type_filter = st.multiselect(
                    "Filter by Type",
                    sorted(df["Type"].unique().tolist()),
                    default=sorted(df["Type"].unique().tolist()),
                    key="edl_type",
                )
                df = df[df["Type"].isin(type_filter)]
            st_table(
                df,
                key="pa_edl",
                export_filename="pa_external_dynamic_lists.csv",
                caption=f"Total custom EDLs: {len(rows)}",
            )
        else:
            st.info("No custom external dynamic lists configured.")

    # ── Custom Objects ────────────────────────────────────────────
    elif tab == "Custom Objects":
        co_tab = lazy_tabs(
            ["Data Patterns", "Spyware", "Vulnerability", "URL Categories"],
            key="pa_obj_co_sub",
        )

        if co_tab == "Data Patterns":
            _show(
                parser.get_data_patterns(),
                key="pa_data_patterns",
                empty="No custom data patterns configured.",
                export_filename="pa_data_patterns.csv",
            )
        elif co_tab == "Spyware":
            _show(
                parser.get_custom_spyware(),
                key="pa_custom_spyware",
                empty="No custom spyware objects configured.",
                export_filename="pa_custom_spyware.csv",
            )
        elif co_tab == "Vulnerability":
            _show(
                parser.get_custom_vulnerability(),
                key="pa_custom_vulnerability",
                empty="No custom vulnerability objects configured.",
                export_filename="pa_custom_vulnerability.csv",
            )
        elif co_tab == "URL Categories":
            _show(
                parser.get_custom_url_categories(),
                key="pa_custom_url_categories",
                empty="No custom URL categories configured.",
                export_filename="pa_custom_url_categories.csv",
            )

    # ── Security Profiles ─────────────────────────────────────────
    elif tab == "Security Profiles":
        pg_rows = parser.get_security_profile_groups()
        if pg_rows:
            render_section_heading("Profile Groups")
            for row in pg_rows:
                with st.expander(f"**{row['Name']}**"):
                    perm_cols = [k for k in row if k != "Name"]
                    cols = st.columns(len(perm_cols))
                    for col, perm in zip(cols, perm_cols):
                        val = row[perm]
                        badge_html = render_badge(
                            val, "allow" if val != "None" else "neutral"
                        )
                        col.markdown(
                            f'<div style="text-align:center;padding:6px">'
                            f'<div style="font-size:10.5px;color:var(--fw-text-muted);margin-bottom:4px">{perm}</div>'
                            f"{badge_html}</div>",
                            unsafe_allow_html=True,
                        )

        sp_tab = lazy_tabs(
            [
                "Antivirus",
                "Anti-Spyware",
                "Vulnerability",
                "URL Filtering",
                "File Blocking",
                "WildFire",
                "Data Filtering",
                "DoS Protection",
            ],
            key="pa_obj_sp_sub",
        )

        if sp_tab == "Antivirus":
            _show(
                parser.get_av_profiles(),
                key="pa_sp_av",
                empty="No custom antivirus profiles.",
                export_filename="pa_antivirus_profiles.csv",
            )

        elif sp_tab == "Anti-Spyware":
            rows = parser.get_spyware_profiles()
            if rows:
                df = pd.DataFrame(rows)

                def hl_sev(row):
                    s = str(row.get("Severity", "")).lower()
                    if "critical" in s:
                        return [_row_tone("danger")] * len(row)
                    if "high" in s:
                        return [_row_tone("warn")] * len(row)
                    return [""] * len(row)

                st_table(
                    df,
                    key="pa_sp_spyware",
                    style_fn=hl_sev,
                    export_filename="pa_antispyware_profiles.csv",
                )
            else:
                st.info("No custom anti-spyware profiles.")

        elif sp_tab == "Vulnerability":
            rows = parser.get_vulnerability_profiles()
            if rows:
                df = pd.DataFrame(rows)

                def hl_vuln(row):
                    s = str(row.get("Severity", "")).lower()
                    if "critical" in s:
                        return [_row_tone("danger")] * len(row)
                    if "high" in s:
                        return [_row_tone("warn")] * len(row)
                    return [""] * len(row)

                st_table(
                    df,
                    key="pa_sp_vuln",
                    style_fn=hl_vuln,
                    export_filename="pa_vulnerability_profiles.csv",
                )
            else:
                st.info("No custom vulnerability profiles.")

        elif sp_tab == "URL Filtering":
            url_profiles = parser.get_url_filtering_profiles()
            if not url_profiles:
                st.info("No custom URL filtering profiles.")
            else:
                selected = st.selectbox(
                    "Select Profile",
                    [p["name"] for p in url_profiles],
                    key="url_prof_sel",
                )
                prof = next((p for p in url_profiles if p["name"] == selected), None)
                if prof:
                    render_section_heading(
                        f"Profile: {selected}",
                        f"{len(prof['categories'])} categories",
                    )
                    cats = prof["categories"]
                    if cats:
                        df = pd.DataFrame(cats)

                        def hl_cat(row):
                            sa = str(row.get("Site Access", "")).lower()
                            if sa == "block":
                                return [_row_tone("danger")] * len(row)
                            if sa == "alert":
                                return [_row_tone("warn")] * len(row)
                            if sa == "allow":
                                return [_row_tone("allow")] * len(row)
                            return [""] * len(row)

                        st_table(
                            df,
                            key=f"pa_sp_url_{selected}",
                            style_fn=hl_cat,
                            export_filename=f"pa_url_filtering_{selected}.csv",
                        )
                    else:
                        st.info("No category overrides configured.")

        elif sp_tab == "File Blocking":
            _show(
                parser.get_file_blocking_profiles(),
                key="pa_sp_file_blocking",
                empty="No custom file blocking profiles.",
                export_filename="pa_file_blocking_profiles.csv",
            )

        elif sp_tab == "WildFire":
            _show(
                parser.get_wildfire_profiles(),
                key="pa_sp_wildfire",
                empty="No custom WildFire profiles.",
                export_filename="pa_wildfire_profiles.csv",
            )

        elif sp_tab == "Data Filtering":
            _show(
                parser.get_data_filtering_profiles(),
                key="pa_sp_data_filtering",
                empty="No custom data filtering profiles.",
                export_filename="pa_data_filtering_profiles.csv",
            )

        elif sp_tab == "DoS Protection":
            _show(
                parser.get_dos_protection_profiles(),
                key="pa_sp_dos",
                empty="No custom DoS protection profiles.",
                export_filename="pa_dos_protection_profiles.csv",
            )

    # ── Log Forwarding ────────────────────────────────────────────
    elif tab == "Log Forwarding":
        rows = parser.get_log_forwarding_profiles()
        if rows:
            df = pd.DataFrame(rows)
            st_table(
                df,
                key="pa_log_forwarding",
                export_filename="pa_log_forwarding.csv",
                caption=f"Total match-list entries: {len(rows)}",
            )
        else:
            st.info("No log forwarding profiles configured.")

    # ── Authentication ────────────────────────────────────────────
    elif tab == "Authentication":
        render_section_heading("Authentication Profiles")
        _show(
            parser.get_auth_profiles(),
            key="pa_auth_profiles",
            export_filename="pa_auth_profiles.csv",
        )
        render_section_heading("Authentication Sequences")
        _show(
            parser.get_auth_sequences(),
            key="pa_auth_sequences",
            export_filename="pa_auth_sequences.csv",
        )

    # ── Decryption Profiles ───────────────────────────────────────
    elif tab == "Decryption Profiles":
        rows = parser.get_decryption_profiles()
        if not rows:
            st.info("No decryption profiles configured.")
        else:
            for row in rows:
                with st.expander(f"**{row['Name']}**"):
                    c1, c2 = st.columns(2)
                    with c1:
                        st.markdown("**SSL Forward Proxy**")
                        for k in [k for k in row if k.startswith("SFP")]:
                            val = row[k]
                            label = k.replace("SFP - ", "")
                            badge_html = render_badge(
                                val, "deny" if val.lower() == "yes" else "allow"
                            )
                            st.markdown(
                                f'<div class="fw-kv-row">'
                                f'<span class="fw-kv-label">{label}</span>'
                                f"{badge_html}</div>",
                                unsafe_allow_html=True,
                            )
                    with c2:
                        st.markdown("**SSL Protocol Settings**")
                        for k in [
                            "Min TLS Version",
                            "Max TLS Version",
                            "Allow SHA1",
                            "Allow 3DES",
                            "Allow RC4",
                        ]:
                            val = row.get(k, "-")
                            st.markdown(f"**{k}:** `{val}`")
                        st.markdown("**No Decryption**")
                        st.markdown(
                            f"Block Untrusted: `{row.get('ND - Block Untrusted','-')}`"
                        )
                        st.markdown(
                            f"Block Expired: `{row.get('ND - Block Expired','-')}`"
                        )

    # ── SD-WAN Link Management ────────────────────────────────────
    elif tab == "SD-WAN Link Mgmt":
        sdwan_tab = lazy_tabs(
            ["Path Quality", "Traffic Distribution", "SaaS Quality", "Error Correction"],
            key="pa_obj_sdwan_sub",
        )
        if sdwan_tab == "Path Quality":
            _show(
                parser.get_sdwan_path_quality(),
                empty="No path quality profiles configured.",
                key="pa_sdwan_path_quality",
                export_filename="pa_sdwan_path_quality.csv",
            )
        elif sdwan_tab == "Traffic Distribution":
            rows = parser.get_sdwan_traffic_dist()
            if rows:
                df = pd.DataFrame(rows)

                def hl_dist(row):
                    dist = str(row.get("Traffic Distribution", "")).lower()
                    if "top" in dist:
                        return [_row_tone("info")] * len(row)
                    if "weighted" in dist:
                        return [_row_tone("purple")] * len(row)
                    return [""] * len(row)

                st_table(
                    df,
                    key="pa_sdwan_traffic_dist",
                    style_fn=hl_dist,
                    export_filename="pa_sdwan_traffic_dist.csv",
                )
            else:
                st.info("No traffic distribution profiles configured.")
        elif sdwan_tab == "SaaS Quality":
            _show(
                parser.get_sdwan_saas_quality(),
                empty="No SaaS quality profiles configured.",
                key="pa_sdwan_saas",
                export_filename="pa_sdwan_saas.csv",
            )
        elif sdwan_tab == "Error Correction":
            _show(
                parser.get_sdwan_error_correction(),
                empty="No error correction profiles configured.",
                key="pa_sdwan_error",
                export_filename="pa_sdwan_error.csv",
            )

    # ── Schedules ─────────────────────────────────────────────────
    elif tab == "Schedules":
        rows = parser.get_schedules()
        if rows:
            df = pd.DataFrame(rows)

            def hl_sched(row):
                r = str(row.get("Recurrence", "")).lower()
                if r == "one-time":
                    return [_row_tone("warn")] * len(row)
                return [""] * len(row)

            one_time = sum(1 for r in rows if str(r.get("Recurrence", "")).lower() == "one-time")
            st_table(
                df,
                key="pa_schedules",
                style_fn=hl_sched,
                export_filename="pa_schedules.csv",
                caption=f"Total: {len(rows)} schedules · Highlighted = one-time ({one_time})",
            )
        else:
            st.info("No schedules configured.")
