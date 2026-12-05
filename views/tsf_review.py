"""Offline diagnostic review and evidence export."""
import re
import io
import csv
from collections import Counter
from datetime import datetime
import streamlit as st
from tsf.smart_search import search
from views.ui_theme import (
    lazy_tabs,
    render_bar_chart,
    render_dataframe,
    render_section_heading,
)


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

def render(state, mode: str | None = None):
    root = str(state.session_root)
    if st.session_state.get("review_root") != root:
        for k in ("review_events", "review_health"):
            st.session_state.pop(k, None)
        st.session_state["review_root"] = root

    if mode == "TAC Evidence":
        st.session_state.setdefault("tsf_review_tab", "TAC Evidence Bundle")

    render_section_heading(
        "Evidence & TAC Bundle",
        "Search log events and assemble a shareable TAC evidence summary.",
    )
    tab = lazy_tabs(["Event Search", "TAC Evidence Bundle"], key="tsf_review_tab")

    if tab == "Event Search":
        with st.form("tsf_review_search_form", border=False):
            c1, c2 = st.columns([2, 3])
            path = c1.text_input("File path contains", "show_log_system")
            query = c2.text_input("Keywords (comma separated)", "critical,error,warning,failed")
            submitted = st.form_submit_button("Search events", type="primary")
        if submitted:
            with st.spinner("Scanning matching logs..."):
                rows, stats = search(state, query, path_filter=path, context=5)
                st.session_state["review_events"] = ([event(r) for r in rows], stats)

        saved = st.session_state.get("review_events")
        if not saved:
            st.info("Run an event search above to inspect log timeline trends or build a TAC bundle.")
            return
        rows, stats = saved
        st.caption(
            "Keyword-selected sample only; level hints are text matches, not verified vendor severity. Timestamps have no inferred timezone."
        )
        if stats.get("limited"):
            st.warning("Scan or result limit reached; results are partial.")
        st.caption(f"{stats.get('files', 0)} files scanned; {stats.get('skipped', 0)} skipped.")
        levels = sorted({r["Level hint"] for r in rows})
        f1, f2, f3 = st.columns([2, 2, 2])
        selected = f1.multiselect("Level hints", levels, default=levels)
        start = f2.text_input("From timestamp (YYYY-MM-DD HH:MM:SS, optional)")
        end = f3.text_input("To timestamp (optional)")
        filtered = [
            r
            for r in rows
            if r["Level hint"] in selected
            and (not start or r["Timestamp"] >= start)
            and (not end or (r["Timestamp"] and r["Timestamp"] <= end))
        ]
        st.metric("Returned events", len(filtered))
        counts = Counter(r["Timestamp"][:13] for r in filtered if r["Timestamp"])
        if counts:
            render_bar_chart(
                {"Hour": sorted(counts), "Events": [counts[k] for k in sorted(counts)]},
                x="Hour",
                y="Events",
                zoom_key="tsf_review_zoom",
            )
        ordered = sorted(filtered, key=lambda r: (not bool(r["Timestamp"]), r["Timestamp"]))[:1000]
        render_dataframe(ordered)

        jumpable = [r for r in ordered if r.get("File") in state.file_index]
        if jumpable:
            jc1, jc2 = st.columns([4, 1], vertical_alignment="bottom")
            with jc1:
                j_idx = st.selectbox(
                    "Open event in File Explorer",
                    range(len(jumpable)),
                    format_func=lambda i: (
                        f"{jumpable[i]['File']}:{jumpable[i]['Line']} — {jumpable[i]['Text'][:90]}"
                    ),
                    key="tsf_review_jump_idx",
                )
            with jc2:
                if st.button("Open in Explorer", key="tsf_review_jump_btn", width="stretch"):
                    from views.tsf_explorer import open_in_explorer
                    target = jumpable[j_idx]
                    open_in_explorer(state, target["File"], int(target.get("Line") or 0))

        st.download_button(
            "Export events",
            csv_bytes(filtered),
            "events.csv",
            "text/csv",
            on_click="ignore",
        )
    else:
        saved = st.session_state.get("review_events")
        if not saved:
            st.info("Run Event Search in the first tab to collect candidate events.")
            return
        rows, _ = saved
        ids = st.multiselect(
            "Select evidence",
            list(range(len(rows))),
            format_func=lambda i: f'{rows[i]["File"]}:{rows[i]["Line"]} {rows[i]["Text"][:100]}',
        )
        summary = st.text_area("Incident summary (your assessment)")
        st.warning(
            "Review and manually redact confidential information before sharing. No automatic redaction guarantee."
        )
        chosen = [rows[i] for i in ids]
        report = summary + "\n\n" + "\n\n".join(
            f'{r["File"]}:{r["Line"]}\n{r["Context"] or r["Text"]}' for r in chosen
        )
        st.text_area("Evidence preview", report, height=250, disabled=True)
        st.download_button(
            "Download evidence text",
            report,
            "tac_evidence.txt",
            "text/plain",
            on_click="ignore",
        )
