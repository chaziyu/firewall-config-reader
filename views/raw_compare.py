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

def page_state(st, total, size, key):
    """Return (page, pages) for a session-backed pager, clamped to range."""
    pages = max(1, (total + size - 1) // size)
    page = min(max(1, int(st.session_state.get(key, 1))), pages)
    st.session_state[key] = page
    return page, pages

def page_controls(st, total, size, key, page, pages, noun="rows"):
    """Render Previous / range summary / Next controls."""
    def go(target):
        st.session_state[key] = target
    prev_col, info_col, next_col = st.columns([1, 4, 1], vertical_alignment="center")
    prev_col.button("‹ Previous", key=key + "_prev", disabled=page <= 1, on_click=go, args=(page - 1,), use_container_width=True)
    start = (page - 1) * size + 1 if total else 0
    end = min(page * size, total)
    from views.ui_theme import render_centered_caption
    with info_col:
        render_centered_caption(f"Showing {start:,}–{end:,} of {total:,} {noun} · Page {page} of {pages}")
    next_col.button("Next ›", key=key + "_next", disabled=page >= pages, on_click=go, args=(page + 1,), use_container_width=True)

def render_raw(st, old, new, old_name, new_name, signature=None, only=None):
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
    if only is None:
        only = st.checkbox("Show differences only", value=False)
    if only:
        rows = [r for r in rows if r[4] != "Unchanged"]
    st.caption("Raw text view includes comments, formatting and potentially sensitive values. Use only in an authorized session.")
    size = 1000
    page_key = f"raw_page_{bool(only)}_{len(rows)}"
    page, pages = page_state(st, len(rows), size, page_key)
    def cell(n, value, status):
        cls = "missing" if n is None else status.lower()
        return '<div class="line '+cls+'"><span class="num">'+(str(n) if n is not None else '')+'</span><span class="code">'+html.escape(value)+'</span></div>'
    body = "".join('<div class="pair">'+cell(i,a,s)+cell(j,b,s)+'</div>' for i,a,j,b,s in rows[(page-1)*size:page*size])
    from views.ui_theme import build_raw_compare_iframe_css, get_theme_mode

    iframe_css = build_raw_compare_iframe_css(get_theme_mode())
    components.html(iframe_css + '<div class="scroll"><div class="head"><div>OLD · '+html.escape(old_name)+"</div><div>NEW · "+html.escape(new_name)+"</div></div>"+body+"</div>",height=725,scrolling=False)
    if pages > 1:
        page_controls(st, len(rows), size, page_key, page, pages, noun="lines")
