"""TSF snapshot dashboard and report export."""
import csv
import io
import pandas as pd
import streamlit as st
from tsf.health import analyze
from views.ui_theme import get_palette, render_section_heading


def _style_health_status(val: object, pal: dict[str, str]) -> str:
    s = str(val or "").lower()
    if s.startswith("critical"):
        return f"color: {pal['danger']}; font-weight: 700; background-color: {pal['danger']}18;"
    if s.startswith("warning"):
        return f"color: {pal['warning']}; font-weight: 700; background-color: {pal['warning']}18;"
    if s.startswith(("healthy", "ok", "good")):
        return f"color: {pal['success']}; font-weight: 600; background-color: {pal['success']}14;"
    if s == "unknown":
        return f"color: {pal['text_muted']};"
    return ""


def render_health(state):
    key = str(state.session_root)
    saved = st.session_state.get("tsf_health_result")
    if saved and saved[0] != key:
        st.session_state.pop("tsf_health_result", None)
        st.session_state.pop("tsf_health_report_cache", None)
        saved = None

    hdr_col, btn_col = st.columns([4, 1], vertical_alignment="center")
    with hdr_col:
        render_section_heading(
            "TSF Health Check",
            "Palo Alto diagnostic snapshot • not live monitoring. Missing evidence is unknown.",
        )
    with btn_col:
        rerun_clicked = st.button("↻ Re-run", key="tsf_health_run", width="stretch")

    if saved is None or rerun_clicked:
        with st.spinner("Reading selected diagnostic files..."):
            saved = (key, analyze(state))
            st.session_state["tsf_health_result"] = saved
            st.session_state.pop("tsf_health_report_cache", None)

    rows, scanned, skipped = saved[1]
    cols = st.columns(3)
    cols[0].metric("Files inspected", scanned)
    cols[1].metric("Review findings", sum(r["Status"].startswith(("Warning", "Critical")) for r in rows))
    cols[2].metric("Unknown metrics", sum(r["Status"] == "Unknown" for r in rows))
    st.caption(
        f"{skipped} candidate files skipped. Thresholds are application heuristics, not vendor fault diagnoses. CPU readings are snapshots."
    )

    for prefix, title in [("Disk ", "Disk utilization"), ("DP CPU / ", "Dataplane CPU by group")]:
        values = [r for r in rows if r["Metric"].startswith(prefix) and r["Value"].endswith("%")]
        if values:
            st.subheader(title)
            st.bar_chart(
                {"Metric": [r["Metric"] for r in values], "Percent": [float(r["Value"][:-1]) for r in values]},
                x="Metric",
                y="Percent",
            )

    pal = get_palette()
    df = pd.DataFrame(rows)
    if not df.empty and "Status" in df.columns:
        try:
            styled = df.style.map(lambda v: _style_health_status(v, pal), subset=["Status"])
            st.dataframe(styled, hide_index=True, width="stretch")
        except Exception:
            st.dataframe(df, hide_index=True, width="stretch")
    else:
        st.dataframe(rows, hide_index=True, width="stretch")

    jumpable = [
        r for r in rows
        if r.get("Source") and r["Source"] in state.file_index
    ]
    if jumpable:
        j_sel_col, j_btn_col = st.columns([4, 1], vertical_alignment="bottom")
        with j_sel_col:
            idx = st.selectbox(
                "Jump to source in File Explorer",
                range(len(jumpable)),
                format_func=lambda i: (
                    f"{jumpable[i]['Metric']} — {jumpable[i]['Source']}"
                    + (f":{jumpable[i]['Line']}" if jumpable[i].get("Line") else "")
                ),
                key="tsf_health_jump_idx",
            )
        with j_btn_col:
            if st.button("Open in Explorer", key="tsf_health_jump_btn", width="stretch"):
                from views.tsf_explorer import open_in_explorer
                target = jumpable[idx]
                open_in_explorer(state, target["Source"], int(target.get("Line") or 0))

    panos_row = next(
        (r for r in rows if r.get("Metric") == "PAN-OS version" and r.get("Value") not in ("", "Unknown")),
        None,
    )
    if panos_row is not None:
        from utils.lifecycle import build_paloalto_lifecycle_card, evaluate_paloalto_lifecycle
        from views.audit_cards import render_lifecycle_section

        render_section_heading("PAN-OS Firmware Lifecycle")
        render_lifecycle_section(
            card_builder=build_paloalto_lifecycle_card,
            evaluate_fn=lambda allow_online, cache_only: evaluate_paloalto_lifecycle(
                panos_row["Value"],
                is_exact_version=True,
                allow_online=allow_online,
                cache_only=cache_only,
            ),
            state_key="tsf_pa",
            signature=f"{key}:{panos_row['Value']}",
        )

    render_section_heading("Export Health Report", "Generate formatted Excel, Word, PDF, or CSV snapshots.")
    exp_c1, exp_c2, exp_c3 = st.columns([3, 2, 2], vertical_alignment="bottom")
    with exp_c1:
        customer = st.text_input("Customer / site (optional)", key="tsf_health_customer")
    with exp_c2:
        fmt = st.selectbox("Report format", ["Excel", "Word", "PDF"], key="tsf_health_fmt")
    with exp_c3:
        gen_clicked = st.button("Generate report", type="primary", key="tsf_health_gen_btn", width="stretch")

    report_sig = (key, customer, fmt, len(rows))
    if gen_clicked:
        from views.health_exports import excel_report, pdf_report, word_report
        fn, ext, mime = {
            "Excel": (excel_report, "xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
            "Word": (word_report, "docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
            "PDF": (pdf_report, "pdf", "application/pdf"),
        }[fmt]
        try:
            data = fn(rows, scanned, skipped, customer)
            st.session_state["tsf_health_report_cache"] = (report_sig, data, f"health_report.{ext}", mime)
        except Exception as exc:
            st.session_state.pop("tsf_health_report_cache", None)
            st.error("Report generation failed: " + type(exc).__name__)

    cached_rep = st.session_state.get("tsf_health_report_cache")
    dl_c1, dl_c2 = st.columns(2)
    with dl_c1:
        output = io.StringIO()
        writer = csv.DictWriter(output, fieldnames=["Metric", "Value", "Status", "Source", "Line", "Command", "Evidence"])
        writer.writeheader()
        for row in rows:
            writer.writerow({k: "'" + v if isinstance(v, str) and v.startswith(("=", "+", "-", "@", "\t", "\r")) else v for k, v in row.items()})
        st.download_button(
            "Download health findings CSV",
            output.getvalue(),
            "tsf_health.csv",
            "text/csv",
            on_click="ignore",
            width="stretch",
        )
    with dl_c2:
        if cached_rep and cached_rep[0] == report_sig:
            _, data, fname, mime = cached_rep
            st.download_button(
                f"Download {fmt} report ({fname})",
                data,
                fname,
                mime,
                on_click="ignore",
                width="stretch",
            )
