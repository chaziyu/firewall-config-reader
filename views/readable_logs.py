import streamlit as st
import pandas as pd
from tsf.readable_logs import scan, vpn_sessions
from views.tsf_review import csv_bytes
from tsf.diagnostic_findings import findings
from tsf.log_groups import summarize, trace_groups
from tsf.vpn_stages import stages
from tsf.log_review_summary import capture_summary, tunnel_summary, review_checks
from tsf.log_bundle import bundle
from views.connection_view import render_connections
from views.health_exports import excel_report, word_report, pdf_report
from views.ui_theme import (
    lazy_tabs,
    render_bar_chart,
    render_dataframe,
    render_section_heading,
)

def render(state=None):
    render_section_heading(
        "Diagnostic log workspace",
        "Offline evidence review. Upload sanitized logs or select a TSF file. No inferred timezone or root cause.",
    )
    st.caption("Use authorized, sanitized logs. Remove credentials and confidential identifiers before upload.")
    root=str(state.session_root) if state else 'standalone'
    if st.session_state.get('readable_root')!=root:
        st.session_state.pop('readable_result',None)
        st.session_state['readable_root']=root
    upload=st.file_uploader("Upload diagnostic text",type=['txt','log','csv','out','zip','tar','tgz','gz'],key='readable_upload')
    path=None
    if state:
        paths=sorted(state.file_index)
        path=st.selectbox("Or select TSF file",['']+paths)
    if st.button("Analyze log",type="primary",key='readable_parse'):
        if upload:
            upload.seek(0)
            try:
                if upload.name.lower().endswith(('.zip','.tar','.tgz','.tar.gz')):
                    result=bundle(upload,upload.name)
                else:
                    result=scan(upload,upload.name)
            except Exception as exc:
                st.session_state.pop('readable_result',None)
                st.error("Unable to read diagnostic file: "+type(exc).__name__)
                return
        elif path:
            entry=state.file_index[path]
            with open(entry.abs_path,'rb') as f: result=scan(f,path)
        else:
            st.info("Select a log first."); return
        st.session_state['readable_result']=result
    saved=st.session_state.get('readable_result')
    if not saved: return
    rows,limited=saved
    if limited: st.warning("Input limit or unsupported binary/long line encountered. Results are partial.")
    if not rows: st.info("No readable events."); return
    categories=sorted({r['Category'] for r in rows})
    levels=sorted({r['Level'] for r in rows})
    st.subheader("Analysis summary")
    m1,m2,m3=st.columns(3)
    m1.metric("Parsed lines",f"{len(rows):,}")
    m2.metric("Source files",len({r["File"] for r in rows}))
    m3.metric("Categories",len(categories))
    _render_log_results(rows, categories, levels, root)


@st.fragment
def _render_log_results(rows, categories, levels, root):
    with st.expander("Filter evidence",expanded=True):
        c1,c2=st.columns(2)
        chosen=c1.multiselect("Category",categories,default=categories)
        severity=c2.multiselect("Severity",levels,default=levels)
        query=st.text_input("Search event or raw evidence",placeholder="Search the original log text")
    filtered=[r for r in rows if r['Category'] in chosen and r['Level'] in severity and query.casefold() in r['Text'].casefold()]
    st.caption(f"Showing {len(filtered):,} of {len(rows):,} parsed lines. VPN session pairs use the full parsed input.")
    tab = lazy_tabs(
        ["Overview", "Event timeline", "VPN sessions", "Diagnostic findings", "Connection visualization", "Original evidence"],
        key="readable_logs_tab",
    )
    if tab == "Overview":
        cat_counts = pd.Series([r['Category'] for r in filtered], dtype='str').value_counts()
        if not cat_counts.empty:
            render_bar_chart(
                {"Category": cat_counts.index.tolist(), "Count": cat_counts.values.tolist()},
                x="Category",
                y="Count",
            )
        else:
            st.info("No events match the current filters.")
        st.caption("Categories are format/keyword hints, not confirmed diagnoses.")
    elif tab == "Event timeline":
        cols = ['File', 'Timestamp', 'Level', 'Category', 'Event', 'State', 'Source', 'Destination', 'Session', 'Trace', 'Line']
        ordered = sorted(filtered, key=lambda r: (not bool(r["Timestamp"]), r["Timestamp"], r["Line"]))
        page = st.number_input("Timeline page", min_value=1, max_value=max(1, (len(ordered) + 249) // 250), step=1, key="log_timeline_page")
        render_dataframe(pd.DataFrame(ordered[(page - 1) * 250:page * 250], columns=cols))
        st.caption("250 events per page. Export filtered events below for the complete selection.")
    elif tab == "VPN sessions":
        pairs = vpn_sessions(rows)
        st.caption("Completed connection pairs in the parsed file; duplicate disconnects ignored. Overlapping connections cannot be distinguished reliably.")
        if pairs:
            render_dataframe(pairs)
            render_bar_chart(
                {
                    "Session": [f"#{i + 1} · {p['Tunnel']}" for i, p in enumerate(pairs)],
                    "Seconds": [p["Seconds"] for p in pairs],
                },
                x="Session",
                y="Seconds",
                zoom_key="readable_vpn_zoom",
            )
        else:
            st.info("No complete SSL VPN status pairs found.")
    elif tab == "Diagnostic findings":
        observed = findings(filtered)
        st.caption("Explicit text indicators only. A finding is not a confirmed root cause; missing evidence is not proof of health.")
        st.metric("Matched observations", len(observed))
        if observed:
            df = pd.DataFrame(observed)
            render_dataframe(df.groupby(["Category", "Observation"]).size().reset_index(name="Count"))
            render_dataframe(df)
            st.download_button("Export observations", csv_bytes(observed), "diagnostic_findings.csv", "text/csv", on_click="ignore")
        else:
            st.info("No supported diagnostic indicators matched the current filters.")
        with st.expander("Grouped diagnostic observations"):
            st.caption("Counts are matched log lines, not distinct incidents. Timestamps retain source clock values.")
            grouped = summarize(filtered)
            if grouped:
                render_dataframe(grouped)
                st.download_button("Export grouped observations", csv_bytes(grouped), "grouped_observations.csv", "text/csv", on_click="ignore")
            else:
                st.info("No recognized observations in the current selection.")
        with st.expander("Trace evidence groups"):
            st.caption("Trace identifiers are grouped within each file only; reused identifiers may represent separate events.")
            traces = trace_groups(filtered)
            if traces:
                render_dataframe(traces)
                selected_trace = st.selectbox("Trace group", range(len(traces)), format_func=lambda i: f'{traces[i]["File"]} | {traces[i]["Trace"]}')
                group = traces[selected_trace]
                render_dataframe([{"Line": r["Line"], "Event": r["Event"]} for r in filtered if r["File"] == group["File"] and r["Trace"] == group["Trace"]][:1000])
            else:
                st.info("No trace identifiers found.")
        with st.expander("VPN and service stage timeline"):
            st.caption("Observed messages only; stages may belong to different connection attempts. No missing stage is inferred.")
            stage_rows = stages(filtered)
            if stage_rows:
                stage_df = pd.DataFrame(stage_rows)
                render_dataframe(stage_df.groupby(["Product hint", "Stage", "Observed message"]).size().reset_index(name="Count"))
                render_dataframe(stage_df)
                st.download_button("Export stage timeline", csv_bytes(stage_rows), "vpn_service_stages.csv", "text/csv", on_click="ignore")
            else:
                st.info("No supported stage messages found.")
        with st.expander("Protocol and tunnel summaries"):
            st.caption("Counts and SA values are observed text, not a reconstructed protocol session.")
            for label, data in [("Packet capture protocol hints", capture_summary(filtered)), ("IPsec SA counters", tunnel_summary(filtered)), ("Suggested investigation checks", review_checks(filtered))]:
                st.subheader(label)
                if data:
                    render_dataframe(data)
                    st.download_button("Export " + label, csv_bytes(data), label.lower().replace(" ", "_") + ".csv", "text/csv", on_click="ignore")
                else:
                    st.info("No matching evidence.")
    elif tab == "Connection visualization":
        render_connections(filtered)
    else:
        page = st.number_input("Page", min_value=1, max_value=max(1, (len(filtered) + 99) // 100), step=1)
        for r in filtered[(page - 1) * 100:page * 100]:
            with st.expander(f"{r['File']}:{r['Line']} | {r['Event'][:120]}"):
                st.code(r['Text'], language=None)
    st.caption("Credential masking is best effort; review exports before sharing.")
    if st.button("Clear parsed results"):
        st.session_state.pop('readable_result', None)
        st.session_state.pop('log_report', None)
        st.rerun(scope="app")
    with st.expander("Diagnostic report"):
        customer = st.text_input("Site / case reference", key="readable_report_customer")
        fmt = st.selectbox("Format", ["Excel", "Word", "PDF"], key="readable_report_fmt")
        sig = (root, customer, fmt, len(filtered))
        if st.button("Prepare diagnostic report", key="readable_report_btn"):
            report_rows = [{"Metric": o["Observation"], "Value": o["Timestamp"], "Status": "Observation", "Source": o["File"], "Line": o["Line"], "Command": o["Category"], "Evidence": o["Evidence"]} for o in findings(filtered)[:1000]]
            fn, ext, mime = {"Excel": (excel_report, "xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"), "Word": (word_report, "docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"), "PDF": (pdf_report, "pdf", "application/pdf")}[fmt]
            try:
                data = fn(report_rows, len({r["File"] for r in rows}), 0, customer + " | Diagnostic observations (maximum 1000; partial input possible)", title="Firewall Diagnostic Log Report")
                st.session_state["log_report"] = (sig, data, "diagnostic_report." + ext, mime)
            except Exception as exc:
                st.session_state.pop("log_report", None)
                st.error("Report generation failed: " + type(exc).__name__)
        cached_log_rep = st.session_state.get("log_report")
        if cached_log_rep and cached_log_rep[0] == sig:
            _, data, fname, mime = cached_log_rep
            st.download_button("Download report", data, fname, mime, on_click="ignore")
    st.download_button("Export filtered events", csv_bytes(filtered), "readable_events.csv", "text/csv", on_click="ignore")
