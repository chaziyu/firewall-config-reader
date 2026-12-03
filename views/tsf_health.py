"""TSF snapshot dashboard."""
import csv
import io
import streamlit as st
from tsf.health import analyze

def render_health(state):
    st.header("TSF Health Check")
    st.caption("Palo Alto diagnostic snapshot • not live monitoring. Missing evidence is unknown.")
    key = str(state.session_root)
    saved = st.session_state.get("tsf_health_result")
    if saved and saved[0] != key:
        st.session_state.pop("tsf_health_result", None)
        saved = None
    if st.button("Analyze health", key="tsf_health_run"):
        with st.spinner("Reading selected diagnostic files..."):
            saved = (key, analyze(state))
            st.session_state["tsf_health_result"] = saved
    if not saved:
        st.info("Run the health check to inspect supported diagnostic files.")
        return
    rows, scanned, skipped = saved[1]
    cols = st.columns(3)
    cols[0].metric("Files inspected", scanned)
    cols[1].metric("Review findings", sum(r["Status"]=="Review" for r in rows))
    cols[2].metric("Unknown metrics", sum(r["Status"]=="Unknown" for r in rows))
    st.caption(f"{skipped} candidate files skipped. Disk usage at or above 80% is a configurable-in-code review heuristic, not a vendor fault diagnosis.")
    st.dataframe(rows, hide_index=True, use_container_width=True)
    st.caption("Source paths and line numbers can be located in File Explorer. Multiple observations are not assumed to be current.")
    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=["Metric","Value","Status","Source","Line"])
    writer.writeheader()
    for row in rows:
        writer.writerow({k: "'" + v if isinstance(v,str) and v.startswith(("=", "+", "-", "@", "\t", "\r")) else v for k,v in row.items()})
    st.download_button("Download health findings CSV",output.getvalue(),"tsf_health.csv","text/csv",on_click="ignore")
