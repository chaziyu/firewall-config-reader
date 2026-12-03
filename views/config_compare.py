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

def excel_report(rows, vendor, old_name, new_name):
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill, Alignment
    from openpyxl.utils import get_column_letter
    wb = Workbook()
    summary = wb.active
    summary.title = "Summary"
    def put(ws, values):
        ws.append([None] * len(values))
        for i, value in enumerate(values, 1):
            cell = ws.cell(ws.max_row, i)
            cell.value = str(value)[:32767] if isinstance(value, str) else value
            if isinstance(value, str):
                cell.data_type = "s"
    # append blank rows can leave max_row at 1 in an empty sheet; use explicit header first
    summary.append(["Configuration comparison", "Details"])
    for values in [("Vendor", vendor), ("Old configuration", old_name), ("New configuration", new_name)]:
        put(summary, values)
    counts = Counter(r["Status"] for r in rows)
    for status in COLORS:
        put(summary, (status, counts[status]))
        summary.cell(summary.max_row, 1).fill = PatternFill("solid", fgColor=COLORS[status])
    put(summary, ("Scope", "Parsed fields; explicit settings only. Best-effort secret masking."))
    put(summary, ("Long values", "Excel cells limited to 32,767 characters."))
    summary.column_dimensions["A"].width = 30
    summary.column_dimensions["B"].width = 95
    for title, subset in [("Changes", [r for r in rows if r["Status"] != "Unchanged"]), ("All configuration", rows)]:
        ws = wb.create_sheet(title)
        ws.append(["Status", "Configuration path", "Field", "Old configuration", "New configuration"])
        for r in subset:
            put(ws, [r[k] for k in ("Status", "Path", "Field", "Before", "After")])
            n = ws.max_row
            status = r["Status"]
            for col in (1, 4, 5):
                if col == 4 and status == "Added" or col == 5 and status == "Removed":
                    continue
                ws.cell(n, col).fill = PatternFill("solid", fgColor=COLORS[status])
                ws.cell(n, col).font = Font(color=INK[status])
            for cell in ws[n]:
                cell.alignment = Alignment(vertical="top", wrap_text=True)
        for i, width in enumerate([16, 55, 28, 65, 65], 1):
            ws.column_dimensions[get_column_letter(i)].width = width
        ws.auto_filter.ref = ws.dimensions
        ws.freeze_panes = "D2"
    for ws in wb:
        for cell in ws[1]:
            cell.fill = PatternFill("solid", fgColor="18365A")
            cell.font = Font(bold=True, color="FFFFFF")
        ws.row_dimensions[1].height = 25
    output = BytesIO()
    wb.save(output)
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
        st.session_state.pop("comparison_result", None)
        return
    if before.size > 50 * 1024**2 or after.size > 50 * 1024**2:
        st.error("Each configuration must be at most 50 MB.")
        return
    signature = (vendor, before.name, after.name, hashlib.sha256(before.getbuffer()).hexdigest(), hashlib.sha256(after.getbuffer()).hexdigest())
    saved = st.session_state.get("comparison_result")
    if saved and saved[0] != signature:
        st.session_state.pop("comparison_result", None)
        saved = None
    if st.button("Compare configurations", key="compare_run"):
        st.session_state.pop("comparison_result", None)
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
        render_raw(st, before.getvalue().decode("utf-8-sig", errors="replace"), after.getvalue().decode("utf-8-sig", errors="replace"), before.name, after.name)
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
    if st.button("Prepare Excel report"):
        with st.spinner("Building workbook..."):
            st.session_state["comparison_excel"] = (signature, excel_report(rows, vendor, before.name, after.name))
    export = st.session_state.get("comparison_excel")
    if export and export[0] == signature:
        st.download_button("Download Excel report", export[1], "configuration_comparison.xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
    if rows:
        df = pd.DataFrame([r for r in rows if r["Status"] != "Unchanged"], columns=["Status","Path","Field","Before","After"])
        safe = df.map(lambda v: "'" + v if isinstance(v, str) and v.startswith(("=", "+", "-", "@", "\t", "\r")) else v)
        st.download_button("Download changes CSV", safe.to_csv(index=False).encode("utf-8"), "configuration_comparison.csv", "text/csv")
