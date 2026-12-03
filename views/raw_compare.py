"""Raw text comparison with bounded alignment and escaped HTML."""
from difflib import SequenceMatcher
import re
import html

def aligned_lines(old, new):
    a, b = old.splitlines(), new.splitlines()
    # Avoid pathological quadratic matching on very large backups.
    matcher = SequenceMatcher(None, a, b, autojunk=True)
    if len(a) + len(b) > 100000:
        raise ValueError("Raw viewer supports up to 100,000 combined lines. Use the structured report for larger backups.")
    def row(i, j, status):
        return (i+1 if i is not None else None, a[i] if i is not None else "",
                j+1 if j is not None else None, b[j] if j is not None else "", status)
    def key(line):
        m = re.match(r"\s*(set|unset|append|unselect)\s+(\S+)", line)
        return m.groups() if m else None
    for tag, i, k, j, l in matcher.get_opcodes():
        if tag == "equal":
            for x,y in zip(range(i,k),range(j,l)):
                yield row(x,y,"Unchanged")
        elif tag == "replace":
            # Align matching command names in changed runs, not unrelated lines.
            ka = [key(x) or ("literal",x) for x in a[i:k]]
            kb = [key(x) or ("literal",x) for x in b[j:l]]
            for t,p,q,u,v in SequenceMatcher(None,ka,kb,autojunk=True).get_opcodes():
                if t == "equal":
                    for x,y in zip(range(i+p,i+q),range(j+u,j+v)):
                        yield row(x,y,"Unchanged" if a[x]==b[y] else "Modified")
                else:
                    for x in range(i+p,i+q):
                        yield row(x,None,"Removed")
                    for y in range(j+u,j+v):
                        yield row(None,y,"Added")
        else:
            for x in range(i,k):
                yield row(x,None,"Removed")
            for y in range(j,l):
                yield row(None,y,"Added")

def render_raw(st, old, new, old_name, new_name, signature=None):
    import streamlit.components.v1 as components
    try:
        cached = st.session_state.get("raw_comparison_cache")
        if signature is not None and cached and cached[0] == signature:
            rows = cached[1]
        else:
            rows = list(aligned_lines(old,new))
            if signature is not None:
                st.session_state["raw_comparison_cache"] = (signature, rows)
    except ValueError as exc:
        st.warning(str(exc))
        return
    only = st.checkbox("Show differences only", value=False)
    if only:
        rows = [r for r in rows if r[4] != "Unchanged"]
    st.caption("Raw text view includes comments, formatting and potentially sensitive values. Use only in an authorized session.")
    size = 1000
    pages = max(1,(len(rows)+size-1)//size)
    page = st.number_input("Text page",1,pages,1,key="raw_page_"+str(pages))
    def cell(n, value, status):
        cls = "missing" if n is None else status.lower()
        return '<div class="line '+cls+'"><span class="num">'+(str(n) if n is not None else '')+'</span><span class="code">'+html.escape(value)+'</span></div>'
    body = "".join('<div class="pair">'+cell(i,a,s)+cell(j,b,s)+'</div>' for i,a,j,b,s in rows[(page-1)*size:page*size])
    components.html("""<style>
    *{box-sizing:border-box}body{margin:0;background:#fff;color:#17202a;font:13px Consolas,monospace}
    .scroll{height:720px;overflow:auto;border:1px solid #aab4c0}
    .pair,.head{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr)}
    .head{position:sticky;top:0;z-index:1;background:#e7edf4;font-weight:bold}
    .head div{padding:10px;overflow-wrap:anywhere;border-right:1px solid #aab4c0}
    .line{display:flex;min-height:21px;border-right:1px solid #aab4c0;line-height:1.5}
    .num{flex:0 0 52px;text-align:right;padding:0 8px;color:#64748b;background:#edf1f5;user-select:none}
    .code{white-space:pre-wrap;overflow-wrap:anywhere;min-width:0;padding:0 6px}
    .added{background:#dcfce7;color:#166534}.removed{background:#fee2e2;color:#991b1b}
    .modified{background:#fef3c7;color:#92400e}.missing{background:#e5e7eb}
    </style><div class="scroll"><div class="head"><div>OLD · """+html.escape(old_name)+"</div><div>NEW · "+html.escape(new_name)+"</div></div>"+body+"</div>",height=725,scrolling=False)
