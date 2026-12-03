"""Aligned structural comparison and formatted Excel export."""
from collections import Counter
from io import BytesIO
import hashlib
import html
import pandas as pd
import streamlit as st
from parsers.config_compare import compare
from views.raw_compare import render_raw

COLORS = {"Added": "DCFCE7", "Removed": "FEE2E2", "Modified": "FEF3C7", "Unchanged": "F1F5F9"}
INK = {"Added": "166534", "Removed": "991B1B", "Modified": "92400E", "Unchanged": "334155"}

def excel_report(rows, vendor, old_name, new_name, full=False, progress=None):
    from openpyxl import Workbook
    from openpyxl.cell import WriteOnlyCell
    from openpyxl.cell.cell import ILLEGAL_CHARACTERS_RE
    from openpyxl.styles import Font, PatternFill, Alignment
    from openpyxl.utils import get_column_letter
    wb = Workbook(write_only=True)
    fills = {k: PatternFill("solid", fgColor=v) for k,v in COLORS.items()}
    fonts = {k: Font(color=v) for k,v in INK.items()}
    header_fill = PatternFill("solid", fgColor="18365A")
    header_font = Font(bold=True, color="FFFFFF")
    alignment = Alignment(vertical="top", wrap_text=True)
    def cell(ws, value, style=None):
        if isinstance(value, str):
            value = ILLEGAL_CHARACTERS_RE.sub("", value)[:32767]
        c = WriteOnlyCell(ws, value=value)
        if isinstance(value, str):
            c.data_type = "s"
        c.alignment = alignment
        if style == "header":
            c.fill, c.font = header_fill, header_font
        elif style in fills:
            c.fill, c.font = fills[style], fonts[style]
        return c
    def put(ws, values, styles=None):
        ws.append([cell(ws, v, styles[i] if styles else None) for i,v in enumerate(values)])
    counts = Counter(r["Status"] for r in rows)
    changed = len(rows) - counts["Unchanged"]
    summary = wb.create_sheet("Summary")
    summary.column_dimensions["A"].width = 30
    summary.column_dimensions["B"].width = 95
    summary.freeze_panes = "A2"
    put(summary, ["Configuration comparison", "Details"], ["header"]*2)
    for values in [("Vendor", vendor), ("Old configuration", old_name), ("New configuration", new_name), ("Report type", "Complete" if full else "Changes only")]:
        put(summary, values)
    for status in COLORS:
        put(summary, (status, counts[status]), [status,None])
    put(summary, ("Scope", "Parsed fields; explicit settings only. Best-effort secret masking."))
    put(summary, ("Long values", "Excel cells limited to 32,767 characters."))
    total = max(1, changed + (len(rows) if full else 0))
    done = 0
    for title, count, include_all in [("Changes", changed, False)] + ([("All configuration", len(rows), True)] if full else []):
        ws = wb.create_sheet(title)
        for i,width in enumerate([16,55,28,65,65],1):
            ws.column_dimensions[get_column_letter(i)].width = width
        ws.freeze_panes = "D2"
        ws.auto_filter.ref = f"A1:E{count+1}"
        put(ws, ["Status","Configuration path","Field","Old configuration","New configuration"], ["header"]*5)
        for r in rows:
            status = r["Status"]
            if not include_all and status == "Unchanged":
                continue
            put(ws, [r[k] for k in ("Status","Path","Field","Before","After")],
                [status,None,None,None if status=="Added" else status,None if status=="Removed" else status])
            done += 1
            if progress and done % 500 == 0:
                progress(min(.95, done/total*.95))
    if progress:
        progress(.97)
    output = BytesIO()
    wb.save(output)
    if progress:
        progress(1.0)
    return output.getvalue()

def render_comparison(sanitize_upload):
    st.header("Configuration Comparison")
    st.caption("Compare backups from the same vendor and configuration scope.")
    vendor = st.radio("Firewall vendor", ["FortiGate", "Palo Alto"], horizontal=True)
    types = ["xml"] if vendor == "Palo Alto" else ["conf", "txt"]
    left, right = st.columns(2)
    with left:
        before = st.file_uploader("Old configuration", type=types, key="compare_before")
    with right:
        after = st.file_uploader("New configuration", type=types, key="compare_after")
    if not before or not after:
        for key in ("comparison_result", "comparison_excel", "raw_comparison_cache"):
            st.session_state.pop(key, None)
        return
    if before.size > 50 * 1024**2 or after.size > 50 * 1024**2:
        st.error("Each configuration must be at most 50 MB.")
        return
    signature = (vendor, before.name, after.name, hashlib.sha256(before.getbuffer()).hexdigest(), hashlib.sha256(after.getbuffer()).hexdigest())
    saved = st.session_state.get("comparison_result")
    if saved and saved[0] != signature:
        for key in ("comparison_result", "comparison_excel", "raw_comparison_cache"):
            st.session_state.pop(key, None)
        saved = None
    if st.button("Compare configurations", key="compare_run"):
        for key in ("comparison_result", "comparison_excel", "raw_comparison_cache"):
            st.session_state.pop(key, None)
        before.seek(0)
        after.seek(0)
        a, b = sanitize_upload(before), sanitize_upload(after)
        if a is None or b is None:
            return
        try:
            with st.spinner("Aligning configuration fields..."):
                rows = compare(a, b, vendor, include_unchanged=True)
        except (ValueError, UnicodeError, SyntaxError) as exc:
            st.error(f"Unable to compare configurations: {exc}")
            return
        saved = (signature, rows)
        st.session_state["comparison_result"] = saved
    if not saved:
        return
    rows = saved[1]
    counts = Counter(r["Status"] for r in rows)
    for col, status in zip(st.columns(4), COLORS):
        col.metric(status, counts[status])
    st.caption("Aligned parsed fields, not raw file lines. Explicit settings only; sensitive fields masked on a best-effort basis.")
    mode = st.radio("Comparison view", ["Side-by-side text", "Structured fields"], horizontal=True)
    if mode == "Side-by-side text":
        render_raw(st, before.getvalue().decode("utf-8-sig", errors="replace"), after.getvalue().decode("utf-8-sig", errors="replace"), before.name, after.name, signature=signature)
    else:
        selected = st.multiselect("Show status", list(COLORS), default=["Added", "Removed", "Modified"])
        query = st.text_input("Filter configuration path or field").casefold()
        filtered = [r for r in rows if r["Status"] in selected and query in (r["Path"] + " " + r["Field"]).casefold()]
        st.caption(f"{len(filtered):,} matching fields. Enable Unchanged to browse both complete parsed configurations.")
        page_size = 100
        pages = max(1, (len(filtered) + page_size - 1) // page_size)
        page = st.number_input("Page", min_value=1, max_value=pages, value=1, key="comparison_page_" + str(pages))
        def cell(value, status, missing=False):
            color = "F8FAFC" if missing else COLORS[status]
            ink = "64748B" if missing else INK[status]
            return f'<td style="background:#{color};color:#{ink};padding:9px;vertical-align:top;white-space:pre-wrap;overflow-wrap:anywhere;font-family:monospace">{html.escape(value or "—")}</td>'
        body = []
        for r in filtered[(page-1)*page_size:page*page_size]:
            status = r["Status"]
            label = html.escape(r["Path"] + " / " + r["Field"])
            body.append(f'<tr><td colspan="2" style="padding:7px;background:#24364b;color:white;overflow-wrap:anywhere">{html.escape(status)} · {label}</td></tr><tr>' + cell(r["Before"], status, status == "Added") + cell(r["After"], status, status == "Removed") + "</tr>")
        st.markdown('<div style="overflow:auto"><table style="width:100%;table-layout:fixed;border-collapse:collapse"><thead><tr><th style="width:50%">Old configuration</th><th style="width:50%">New configuration</th></tr></thead><tbody>' + "".join(body) + "</tbody></table></div>", unsafe_allow_html=True)
    @st.fragment
    def export_panel():
        st.subheader("Export configuration report")
        scope = st.radio("Report scope", ["Changes only", "Complete configuration"], horizontal=True)
        export_key = (signature, scope)
        export = st.session_state.get("comparison_excel")
        if export and export[0] != export_key:
            st.session_state.pop("comparison_excel", None)
            export = None
        if st.button("Prepare Excel report", disabled=bool(export)):
            bar = st.progress(0.0, text="Building workbook...")
            try:
                data = excel_report(rows, vendor, before.name, after.name, full=scope=="Complete configuration", progress=lambda v: bar.progress(v, text="Building workbook..."))
                export = (export_key, data)
                st.session_state["comparison_excel"] = export
                st.success("Excel report ready.")
            except Exception as exc:
                st.error(f"Unable to generate Excel report: {type(exc).__name__}")
            finally:
                bar.empty()
        if export:
            st.download_button("Download Excel report", export[1], "configuration_comparison.xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", on_click="ignore")
        if st.button("Prepare changes CSV"):
            df = pd.DataFrame([r for r in rows if r["Status"] != "Unchanged"], columns=["Status","Path","Field","Before","After"])
            safe = df.map(lambda v: "'" + v if isinstance(v, str) and v.startswith(("=", "+", "-", "@", "\t", "\r")) else v)
            st.download_button("Download changes CSV", safe.to_csv(index=False).encode("utf-8"), "configuration_comparison.csv", "text/csv", on_click="ignore")
    export_panel()
