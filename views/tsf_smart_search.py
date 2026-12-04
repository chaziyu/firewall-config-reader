"""Smart search UI; results are kept in the current Streamlit session."""
import csv
import io
import streamlit as st
from tsf.smart_search import search
from views.ui_theme import lazy_tabs, render_section_heading

PRESETS = {"Custom":"", "System":"error, failed, timeout", "HA":"failover, suspended, synchronization",
           "VPN":"IKE, negotiation, mismatch", "GlobalProtect":"portal, gateway, authentication",
           "Routing":"BGP, OSPF, adjacency", "Hardware":"thermal, alarm, disk",
           "Crash":"crash, core dump, watchdog", "Interfaces":"link down, link up, LACP",
           "Resources":"CPU, memory, buffer", "Panorama":"out-of-sync, disconnected, commit"}

def render_smart_search(state):
    render_section_heading(
        "TSF Smart Search",
        "Search extracted text directly, including extensionless and large logs. Results are offline evidence, not a diagnosis.",
    )
    if st.session_state.get("smart_root") != str(state.session_root):
        st.session_state.pop("smart_result", None)
        st.session_state["smart_root"] = str(state.session_root)

    def preset_changed():
        st.session_state["smart_query"] = PRESETS[st.session_state["smart_preset"]]

    st.selectbox("Troubleshooting preset", list(PRESETS), key="smart_preset", on_change=preset_changed)
    with st.form("smart_search_form"):
        c1, c2, c3 = st.columns([3, 1, 1])
        query = c1.text_input("Keywords or phrase", key="smart_query", placeholder="error, timeout, failed")
        mode = c2.selectbox("Match type", ["Any keyword", "All keywords", "Exact phrase"])
        scope = c3.selectbox("Search scope", ["All files", "Filename and path"])
        p1, p2 = st.columns([3, 1])
        path = p1.text_input("Limit to filename or path (optional)", placeholder="show_log_system")
        context = p2.selectbox("Context lines before and after", [0, 5, 10, 20], index=1)
        st.caption("Separate keywords with commas. All keywords must occur on the same line. Exact phrase treats the entire input literally.")
        run = st.form_submit_button("Search", type="primary")
    if run:
        if not query.strip():
            st.warning("Enter a keyword or phrase.")
        else:
            with st.spinner("Scanning selected files..."):
                rows, stats = search(state, query, mode, scope, path, context)
                st.session_state["smart_result"] = (query, rows, stats)
                st.session_state["smart_page"] = 1
    saved = st.session_state.get("smart_result")
    if not saved:
        return
    q, rows, stats = saved
    if not stats:
        st.info("No valid search terms.")
        return
    st.text("Results for: " + q)
    a, b, c = st.columns(3)
    a.metric("Returned matches", len(rows))
    b.metric("Matching files", len({r["File"] for r in rows}))
    c.metric("Files scanned", stats["files"])
    st.caption(f'{stats["bytes"]/1048576:.1f} MiB scanned; {stats["skipped"]} files skipped; {stats["long_lines"]} oversized lines skipped.')
    if stats["limited"]:
        st.warning("Search stopped at the 1,000-result or 256 MiB scan limit. Narrow the path or keywords for more complete results.")
    if not rows:
        st.info("No matches in the scanned data.")
        return
    files = sorted({r["File"] for r in rows})
    f_col, o_col = st.columns([2, 2], vertical_alignment="bottom")
    with f_col:
        chosen = st.selectbox("Filter matching file", ["All matching files", *files], key="smart_file_filter")
    filtered = [r for r in rows if chosen == "All matching files" or r["File"] == chosen]
    with o_col:
        order = st.radio("Result order", ["File and line", "Most matches per file"], horizontal=True)
    counts = {f: sum(r["File"] == f for r in filtered) for f in files}
    filtered.sort(key=lambda r: ((-counts[r["File"]] if order.startswith("Most") else 0), r["File"], r["Line"]))
    pages = max(1, (len(filtered) + 24) // 25)
    if st.session_state.get("smart_page", 1) > pages:
        st.session_state["smart_page"] = 1
    page = st.number_input("Page", min_value=1, max_value=pages, key="smart_page", step=1)
    st.caption(f"Page {page} of {pages} · {len(filtered)} returned matches after filter")

    page_rows = filtered[(page - 1) * 25:page * 25]
    view_tab = lazy_tabs(["Context cards", "Table"], key="tsf_smart_view_tab")
    if view_tab == "Context cards":
        for i, r in enumerate(page_rows):
            with st.expander(f'{r["File"]} : {r["Line"]}' if r["Line"] else r["File"]):
                st.code(r["Text"], language=None)
                if r["Context"]:
                    st.code(r["Context"], language=None)
                if r["File"] in state.file_index:
                    if st.button(
                        "Open in File Explorer",
                        key=f"smart_open_{page}_{i}_{r['File']}_{r['Line']}",
                    ):
                        from views.tsf_explorer import open_in_explorer
                        open_in_explorer(state, r["File"], int(r["Line"] or 0))
    else:
        st.dataframe(
            [{k: v for k, v in r.items() if k != "Context"} for r in page_rows],
            hide_index=True,
            width="stretch",
        )
    out = io.StringIO()
    writer = csv.DictWriter(out, fieldnames=["File","Line","Text","Context"])
    writer.writeheader()
    for r in filtered:
        writer.writerow({k: "'" + v if isinstance(v,str) and v.lstrip().startswith(("=","+","-","@")) else v for k,v in r.items()})
    st.caption("Export may contain confidential diagnostic information. Review before sharing.")
    st.download_button("Download filtered evidence CSV", out.getvalue(), "tsf_search.csv", "text/csv", on_click="ignore")
