"""Offline diagnostic review and evidence export."""
import re
import io
import csv
from collections import Counter
from datetime import datetime
import streamlit as st
from tsf.smart_search import search
from tsf.health import analyze

def event(row):
    text = row["Text"]
    m = re.search(r"\b\d{4}[-/]\d{2}[-/]\d{2}[ T]\d{2}:\d{2}:\d{2}\b", text)
    stamp = ""
    if m:
        try:
            stamp = datetime.fromisoformat(m[0].replace("/", "-")).isoformat(sep=" ")
        except ValueError:
            pass
    level = re.search(r"\b(critical|error|warning|warn|info|debug)\b", text, re.I)
    return {**row, "Timestamp": stamp, "Level hint": level[0].lower() if level else "unknown"}

def csv_bytes(rows):
    out = io.StringIO()
    if rows:
        writer = csv.DictWriter(out, fieldnames=list(rows[0]))
        writer.writeheader()
        for row in rows:
            writer.writerow({k: "'" + v if isinstance(v,str) and v.lstrip().startswith(("=","+","-","@")) else v for k,v in row.items()})
    return out.getvalue().encode("utf-8")

def render(state, mode):
    root = str(state.session_root)
    if st.session_state.get("review_root") != root:
        for k in ("review_events","review_health"):
            st.session_state.pop(k,None)
        st.session_state["review_root"] = root
    st.header(mode)
    if mode == "Log Analyzer":
        path = st.text_input("File path contains", "show_log_system")
        query = st.text_input("Keywords (comma separated)", "critical,error,warning,failed")
        if st.button("Analyze logs"):
            rows, stats = search(state, query, path_filter=path, context=5)
            st.session_state["review_events"] = ([event(r) for r in rows],stats)
        saved = st.session_state.get("review_events")
        if not saved: return
        rows, stats = saved
        st.caption("Keyword-selected sample only; level hints are text matches, not verified vendor severity. Timestamps have no inferred timezone.")
        if stats.get("limited"): st.warning("Scan or result limit reached; results are partial.")
        st.caption(f"{stats.get('files',0)} files scanned; {stats.get('skipped',0)} skipped.")
        levels = sorted({r["Level hint"] for r in rows})
        selected = st.multiselect("Level hints",levels,default=levels)
        start = st.text_input("From timestamp (YYYY-MM-DD HH:MM:SS, optional)")
        end = st.text_input("To timestamp (optional)")
        filtered = [r for r in rows if r["Level hint"] in selected and (not start or r["Timestamp"] >= start) and (not end or (r["Timestamp"] and r["Timestamp"] <= end))]
        st.metric("Returned events",len(filtered))
        counts = Counter(r["Timestamp"][:13] for r in filtered if r["Timestamp"])
        if counts:
            st.bar_chart({"Hour":sorted(counts),"Events":[counts[k] for k in sorted(counts)]},x="Hour",y="Events")
        st.dataframe(sorted(filtered,key=lambda r:(not bool(r["Timestamp"]),r["Timestamp"]))[:1000],hide_index=True)
        st.download_button("Export events",csv_bytes(filtered),"events.csv","text/csv",on_click="ignore")
    elif mode == "Health Report":
        if st.button("Prepare report"):
            st.session_state["review_health"] = analyze(state)
        saved = st.session_state.get("review_health")
        if not saved: return
        rows, scanned, skipped = saved
        st.metric("Files inspected",scanned)
        st.metric("Review findings",sum(r["Status"].startswith(("Warning","Critical")) for r in rows))
        st.caption(f"{skipped} candidates skipped. Offline snapshot; unknown is not healthy.")
        st.dataframe(rows,hide_index=True)
        from views.health_exports import excel_report, word_report, pdf_report
        customer = st.text_input("Customer / site (optional)")
        fmt = st.selectbox("Report format", ["Excel", "Word", "PDF"])
        if st.button("Generate formatted report"):
            fn, ext, mime = {
                "Excel": (excel_report, "xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
                "Word": (word_report, "docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
                "PDF": (pdf_report, "pdf", "application/pdf"),
            }[fmt]
            try:
                data = fn(rows, scanned, skipped, customer)
                st.download_button("Download formatted report", data, "health_report."+ext, mime, on_click="ignore")
            except Exception as exc:
                st.error("Report generation failed: "+type(exc).__name__)
        st.download_button("Download health report CSV",csv_bytes(rows),"health_report.csv","text/csv",on_click="ignore")
    else:
        saved = st.session_state.get("review_events")
        if not saved:
            st.info("Run Log Analyzer first.")
            return
        rows,_ = saved
        ids = st.multiselect("Select evidence",list(range(len(rows))),format_func=lambda i:f'{rows[i]["File"]}:{rows[i]["Line"]} {rows[i]["Text"][:100]}')
        summary = st.text_area("Incident summary (your assessment)")
        st.warning("Review and manually redact confidential information before sharing. No automatic redaction guarantee.")
        chosen = [rows[i] for i in ids]
        report = summary + "\n\n" + "\n\n".join(f'{r["File"]}:{r["Line"]}\n{r["Context"] or r["Text"]}' for r in chosen)
        st.text_area("Evidence preview",report,height=250,disabled=True)
        st.download_button("Download evidence text",report,"tac_evidence.txt","text/plain",on_click="ignore")
