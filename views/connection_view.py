"""Render passive evidence diagrams without external services."""
import streamlit as st
from html import escape
from tsf.connection_view import conversations
from tsf.log_groups import trace_groups
from views.tsf_review import csv_bytes

def render_connections(rows):
    st.subheader("Observed TCP conversations")
    st.caption("IPv4 TCP text captures only. Grouped by endpoint pair and file; repeated observations, reused ports and NAT can prevent reliable session reconstruction.")
    groups=conversations(rows)
    if groups:
        summary=[{k:v for k,v in g.items() if k!="Events"} for g in groups]
        st.dataframe(summary,hide_index=True)
        i=st.selectbox("Observed conversation",range(len(groups)),format_func=lambda i:f'{groups[i]["Endpoint A"]} ↔ {groups[i]["Endpoint B"]} | {groups[i]["File"]}')
        g=groups[i]
        c1,c2=st.columns(2)
        c1.metric("Observed state",g["State"])
        c2.metric("Captured lines",g["Observed lines"])
        st.caption("Sequence of observed lines (first 100); not proof of delivery or application success.")
        with st.container(border=True):
            left,right=st.columns(2)
            left.markdown("**Endpoint A**")
            left.code(g["Endpoint A"],language=None)
            right.markdown("**Endpoint B**")
            right.code(g["Endpoint B"],language=None)
            for event in g["Events"][:100]:
                forward=event["Source"]==g["Endpoint A"]
                arrow="→" if forward else "←"
                flags=escape(event["Flags"])
                line=escape(str(event["Line"]))
                st.markdown(f'<div style="display:grid;grid-template-columns:1fr 2fr 1fr;align-items:center;gap:8px;padding:8px 0;border-bottom:1px solid #64748b44"><span style="text-align:center">A</span><span style="text-align:center"><strong>{arrow} {flags}</strong><br><small>Line {line}</small></span><span style="text-align:center">B</span></div>',unsafe_allow_html=True)
        st.download_button("Export conversation evidence",csv_bytes(g["Events"]),"conversation.csv","text/csv",on_click="ignore")
    else: st.info("No supported TCP capture lines found.")
    st.subheader("Debug flow evidence sequence")
    traces=trace_groups(rows)
    if traces:
        i=st.selectbox("Select trace",range(len(traces)),format_func=lambda i:f'{traces[i]["File"]} | {traces[i]["Trace"]}',key="visual_trace")
        g=traces[i]
        events=[r for r in rows if r["File"]==g["File"] and r["Trace"]==g["Trace"]]
        for event in events[:100]:
            st.write(f'↓ Line {event["Line"]}: {event["Event"]}')
        st.download_button("Export trace evidence",csv_bytes(events),"trace.csv","text/csv",on_click="ignore")
    else: st.info("No trace groups found.")
    st.caption("Capture and debug groups are independent; cross-source matches are not inferred.")
