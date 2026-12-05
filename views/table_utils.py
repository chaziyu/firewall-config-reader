"""
views/table_utils.py
════════════════════
Single source of truth for EVERY table in the app (FortiGate + Palo Alto).

Usage
-----
    from views.table_utils import st_table

    st_table(rows_or_df, key="unique_key_per_call")

Features
--------
* Free-text 🔎 search  — substring match across all columns (or one chosen column)
* ⬇️ CSV export button — always shown; exports the FILTERED rows
* Optional pandas row-styler passed through
* Row count caption

`key` must be unique per rendered table — use descriptive names.
`export_filename` defaults to  key + ".csv"
"""

from __future__ import annotations
import pandas as pd
import streamlit as st
from views.ui_theme import get_native_theme_mode, get_palette, get_theme_mode

_STYLER_MAX_ROWS = 1000


@st.cache_data(show_spinner=False, max_entries=64)
def _build_display_df(
    content_hash: str, table_key: str, fingerprint: tuple, _rows: list
) -> pd.DataFrame:
    df = pd.DataFrame(_rows)
    display_cols = [c for c in df.columns if not c.startswith("_")]
    return df[display_cols]


def _compute_search_blob(df_disp: pd.DataFrame, cols_tuple: tuple[str, ...]) -> pd.Series:
    if not cols_tuple:
        return pd.Series([""] * len(df_disp), index=df_disp.index, dtype="object")
    col_lists = [df_disp[c].fillna("").astype(str).tolist() for c in cols_tuple]
    return pd.Series(
        ["\x1f".join(vals).lower() for vals in zip(*col_lists)],
        index=df_disp.index,
        dtype="object",
    )


@st.cache_data(show_spinner=False, max_entries=64)
def _get_search_blob_cached(
    content_hash: str,
    table_key: str,
    fingerprint: tuple,
    _df_disp: pd.DataFrame,
    cols_tuple: tuple[str, ...],
) -> pd.Series:
    return _compute_search_blob(_df_disp, cols_tuple)


def _render_table_body(
    df_disp: pd.DataFrame,
    content_hash: str,
    fingerprint: tuple,
    cols_list: list[str],
    key: str,
    fname: str,
    style_fn,
    height: int | None,
    caption: str,
) -> None:
    # ── toolbar ────────────────────────────────────────────────
    tc1, tc2, tc3 = st.columns([5, 2.2, 1.3])
    with tc1:
        q = st.text_input(
            "🔎",
            value="",
            key=f"{key}__q",
            placeholder="Search…",
            label_visibility="collapsed",
        )
    with tc2:
        col_sel = st.selectbox(
            "col",
            ["All columns"] + cols_list,
            key=f"{key}__col",
            label_visibility="collapsed",
        )

    # ── filter ─────────────────────────────────────────────────
    ql = q.strip().lower()
    if ql:
        if col_sel == "All columns":
            cols_tuple = tuple(cols_list)
            if content_hash:
                search_blob = _get_search_blob_cached(
                    content_hash, key, fingerprint, df_disp, cols_tuple
                )
            else:
                search_blob = _compute_search_blob(df_disp, cols_tuple)
            mask = search_blob.str.contains(ql, regex=False, na=False)
        else:
            mask = (
                df_disp[col_sel]
                .fillna("")
                .astype(str)
                .str.lower()
                .str.contains(ql, regex=False, na=False)
            )
        filtered = df_disp[mask]
    else:
        filtered = df_disp

    n, total = len(filtered), len(df_disp)

    # ── export ─────────────────────────────────────────────────
    with tc3:
        def _csv_bytes(_df=filtered):
            return _df.to_csv(index=False).encode("utf-8")

        st.download_button(
            "Export CSV",
            data=_csv_bytes,
            file_name=fname,
            mime="text/csv",
            key=f"{key}__csv",
            help=f"Export {n} row(s) → {fname}",
            on_click="ignore",
            width="stretch",
        )

    # ── render ─────────────────────────────────────────────────
    kw: dict = {"width": "stretch", "hide_index": True}
    if height:
        kw["height"] = height

    use_styler = not filtered.empty and len(filtered) <= _STYLER_MAX_ROWS
    if use_styler and get_theme_mode() != get_native_theme_mode():
        pal = get_palette()
        styler = filtered.style.set_properties(
            **{"background-color": pal["surface"], "color": pal["text"]}
        )
        if style_fn is not None:
            styler = styler.apply(style_fn, axis=1)
        st.dataframe(styler, **kw)
    elif use_styler and style_fn is not None:
        st.dataframe(filtered.style.apply(style_fn, axis=1), **kw)
    else:
        st.dataframe(filtered, **kw)

    parts = [f"**{n}** / **{total}** rows" if ql else f"**{total}** rows"]
    if not use_styler and not filtered.empty and style_fn is not None:
        parts.append("Filter to ≤1,000 rows for row highlighting")
    if caption:
        parts.append(caption)
    st.caption("  ·  ".join(parts))


@st.fragment
def _render_table_fragment(
    df_disp: pd.DataFrame,
    content_hash: str,
    fingerprint: tuple,
    cols_list: list[str],
    key: str,
    fname: str,
    style_fn,
    height: int | None,
    caption: str,
) -> None:
    _render_table_body(
        df_disp=df_disp,
        content_hash=content_hash,
        fingerprint=fingerprint,
        cols_list=cols_list,
        key=key,
        fname=fname,
        style_fn=style_fn,
        height=height,
        caption=caption,
    )


def st_table(
    data,
    key: str,
    title: str = "",
    style_fn=None,
    height: int | None = None,
    caption: str = "",
    export_filename: str | None = None,
    use_fragment: bool = True,
) -> None:
    content_hash = str(st.session_state.get("content_hash", "") or "")

    if isinstance(data, list):
        if not data:
            st.info("No data found.")
            return
        fingerprint: tuple = (len(data), id(data[0]), id(data[-1]))
        if content_hash:
            df_disp = _build_display_df(content_hash, key, fingerprint, data)
        else:
            df = pd.DataFrame(data)
            display_cols = [c for c in df.columns if not c.startswith("_")]
            df_disp = df[display_cols]
    elif isinstance(data, pd.DataFrame):
        if data.empty:
            st.info("No data found.")
            return
        display_cols = [c for c in data.columns if not c.startswith("_")]
        df_disp = data[display_cols]
        fingerprint = (len(df_disp), tuple(df_disp.columns), id(df_disp))
    else:
        st.info("No data found.")
        return

    if title:
        st.markdown(
            f'<div style="font-size:14px;font-weight:700;color:var(--fw-text);'
            f'margin:8px 0 4px">{title}</div>',
            unsafe_allow_html=True,
        )

    cols_list = list(df_disp.columns)
    fname = export_filename or f"{key}.csv"

    if use_fragment:
        _render_table_fragment(
            df_disp=df_disp,
            content_hash=content_hash,
            fingerprint=fingerprint,
            cols_list=cols_list,
            key=key,
            fname=fname,
            style_fn=style_fn,
            height=height,
            caption=caption,
        )
    else:
        _render_table_body(
            df_disp=df_disp,
            content_hash=content_hash,
            fingerprint=fingerprint,
            cols_list=cols_list,
            key=key,
            fname=fname,
            style_fn=style_fn,
            height=height,
            caption=caption,
        )
