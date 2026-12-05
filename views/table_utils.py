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
from views.ui_theme import (
    render_dataframe,
    render_table_title,
)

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

    # ── paginate (>1,000 rows) + render ────────────────────────
    page_key = f"{key}__page"
    if n > _STYLER_MAX_ROWS:
        total_pages = (n + _STYLER_MAX_ROWS - 1) // _STYLER_MAX_ROWS
        cur_page = int(st.session_state.get(page_key, 1))
        st.session_state[page_key] = max(1, min(total_pages, cur_page))
        pcol_input, pcol_info = st.columns([1.2, 4.8], vertical_alignment="center")
        with pcol_input:
            page = int(
                st.number_input(
                    f"Page (1–{total_pages})",
                    min_value=1,
                    max_value=total_pages,
                    step=1,
                    key=page_key,
                )
            )
        start = (page - 1) * _STYLER_MAX_ROWS
        end = min(n, start + _STYLER_MAX_ROWS)
        with pcol_info:
            st.caption(
                f"Showing rows **{start + 1:,}–{end:,}** of **{n:,}** "
                f"(page {page}/{total_pages}) · Export CSV includes all {n:,} filtered rows"
            )
        display_df = filtered.iloc[start:end]
    else:
        display_df = filtered

    render_dataframe(
        display_df,
        style_fn=style_fn,
        height=height,
        max_styler_rows=_STYLER_MAX_ROWS,
    )

    parts = [f"**{n:,}** / **{total:,}** rows" if ql else f"**{total:,}** rows"]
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


def _table_fingerprint(data) -> tuple:
    """Return a deterministic content-based cache fingerprint for a list or DataFrame."""
    if isinstance(data, list):
        keys = tuple(data[0].keys()) if isinstance(data[0], dict) else None
        return (len(data), keys, repr(data[0]), repr(data[-1]))
    return (
        len(data),
        tuple(data.columns),
        repr(data.iloc[0].to_dict()),
        repr(data.iloc[-1].to_dict()),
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
        fingerprint = _table_fingerprint(data)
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
        fingerprint = _table_fingerprint(df_disp)
    else:
        st.info("No data found.")
        return

    if title:
        render_table_title(title)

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
