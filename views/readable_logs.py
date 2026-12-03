import streamlit as st
import pandas as pd
from tsf.readable_logs import scan, vpn_sessions
from views.tsf_review import csv_bytes
from tsf.diagnostic_findings import findings

def render(state=None):
    st.header("Readable Log Analyzer")
    st.caption("Offline evidence review. Upload text logs or select a TSF file. No inferred timezone or root cause.")
    root=str(state.session_root) if state else 'standalone'
    if st.session_state.get('readable_root')!=root:
        st.session_state.pop('readable_result',None)
        st.session_state['readable_root']=root
    upload=st.file_uploader("Upload diagnostic text",type=['txt','log','csv','out'],key='readable_upload')
    path=None
    if state:
        paths=sorted(state.file_index)
        path=st.selectbox("Or select TSF file",['']+paths)
    if st.button("Parse log",key='readable_parse'):
        if upload:
            upload.seek(0)
            result=scan(upload,upload.name)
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
    st.metric("Parsed lines",len(rows))
    categories=sorted({r['Category'] for r in rows})
    levels=sorted({r['Level'] for r in rows})
    chosen=st.multiselect("Category",categories,default=categories)
    severity=st.multiselect("Severity",levels,default=levels)
    query=st.text_input("Search event or raw evidence")
    filtered=[r for r in rows if r['Category'] in chosen and r['Level'] in severity and query.casefold() in r['Text'].casefold()]
    st.metric("Matching lines",len(filtered))
    overview,timeline,sessions,diagnostics,raw=st.tabs(["Overview","Event timeline","VPN sessions","Diagnostic findings","Original evidence"])
    with overview:
        st.bar_chart(pd.Series([r['Category'] for r in filtered],dtype='str').value_counts())
        st.caption("Categories are format/keyword hints, not confirmed diagnoses.")
    with timeline:
        cols=['Timestamp','Level','Category','Event','State','Source','Destination','Session','Trace','Line']
        st.dataframe(pd.DataFrame(sorted(filtered,key=lambda r:(not bool(r["Timestamp"]),r["Timestamp"],r["Line"])),columns=cols),hide_index=True)
    with sessions:
        pairs=vpn_sessions(rows)
        st.caption("Completed connection pairs in the parsed file; duplicate disconnects ignored. Overlapping connections cannot be distinguished reliably.")
        if pairs:
            st.dataframe(pairs,hide_index=True)
            st.bar_chart(pd.DataFrame(pairs)['Seconds'])
        else: st.info("No complete SSL VPN status pairs found.")
    with diagnostics:
        observed=findings(filtered)
        st.caption("Explicit text indicators only. A finding is not a confirmed root cause; missing evidence is not proof of health.")
        st.metric("Matched observations",len(observed))
        if observed:
            df=pd.DataFrame(observed)
            st.dataframe(df.groupby(["Category","Observation"]).size().reset_index(name="Count"),hide_index=True)
            st.dataframe(df,hide_index=True)
            st.download_button("Export observations",csv_bytes(observed),"diagnostic_findings.csv","text/csv",on_click="ignore")
        else: st.info("No supported diagnostic indicators matched the current filters.")
    with raw:
        page=st.number_input("Page",min_value=1,max_value=max(1,(len(filtered)+99)//100),step=1)
        for r in filtered[(page-1)*100:page*100]:
            with st.expander(f"{r['Line']} | {r['Event'][:120]}"):
                st.code(r['Text'],language=None)
    st.caption("Credential masking is best effort; review exports before sharing.")
    st.download_button("Export filtered events",csv_bytes(filtered),"readable_events.csv","text/csv",on_click="ignore")
