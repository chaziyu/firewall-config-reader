"""Centralized theme palette, CSS injection, and shared UI components for all views."""

from __future__ import annotations

from html import escape
from pathlib import Path
import re
import sys
from typing import Iterable

import streamlit as st


_DARK_PALETTE: dict[str, str] = {
    "bg": "#101015",
    "surface": "#181822",
    "surface_alt": "#222230",
    "sidebar_bg": "#16161f",
    "border": "#7c779a",
    "text": "#f3f1ff",
    "text_muted": "#a8a3bd",
    "accent": "#7551d6",
    "accent_hover": "#8867e5",
    "accent_soft": "#c4b5fd",
    "success": "#3fb950",
    "warning": "#d29922",
    "danger": "#f85149",
    "info": "#58a6ff",
    "hover": "#262636",
    "selected": "#2b2347",
    "code_bg": "#12121a",
    "row_disabled_bg": "#3a1f24",
    "row_disabled_fg": "#a8a3bd",
    "row_panorama_bg": "#2b2144",
    "row_panorama_fg": "#f3f1ff",
    "sidebar_toggle": "#ffffff",
    "diff_del_fg": "#ff7b72",
    "diff_ins_fg": "#7ee787",
    "code_comment_fg": "#9b96b4",
    "code_tag_fg": "#a5d6ff",
    "code_attr_fg": "#d2a8ff",
    "code_str_fg": "#7ee787",
    "diff_added_bg": "#163322",
    "diff_added_fg": "#7ee787",
    "diff_removed_bg": "#3a1f24",
    "diff_removed_fg": "#ff7b72",
    "diff_modified_bg": "#3b2e16",
    "diff_modified_fg": "#f2cc60",
    "diff_missing_bg": "#1a1a24",
    "diff_head_bg": "#222230",
    "diff_num_bg": "#16161f",
    "diff_num_fg": "#a8a3bd",
}

_LIGHT_PALETTE: dict[str, str] = {
    "bg": "#efedf7",
    "surface": "#ffffff",
    "surface_alt": "#e5e1f2",
    "sidebar_bg": "#f9f8fc",
    "border": "#b5aecb",
    "text": "#120f1c",
    "text_muted": "#423c57",
    "accent": "#5b35b5",
    "accent_hover": "#482699",
    "accent_soft": "#482699",
    "success": "#1a7f37",
    "warning": "#9a6700",
    "danger": "#cf222e",
    "info": "#0969da",
    "hover": "#dcd6ee",
    "selected": "#d5c7f7",
    "code_bg": "#e9e5f5",
    "row_disabled_bg": "#fdecea",
    "row_disabled_fg": "#4e4763",
    "row_panorama_bg": "#f3e8ff",
    "row_panorama_fg": "#120f1c",
    "sidebar_toggle": "#000000",
    "diff_del_fg": "#cf222e",
    "diff_ins_fg": "#1a7f37",
    "code_comment_fg": "#5b5572",
    "code_tag_fg": "#0550ae",
    "code_attr_fg": "#6f42c1",
    "code_str_fg": "#116329",
    "diff_added_bg": "#dcfce7",
    "diff_added_fg": "#166534",
    "diff_removed_bg": "#fee2e2",
    "diff_removed_fg": "#991b1b",
    "diff_modified_bg": "#fef3c7",
    "diff_modified_fg": "#92400e",
    "diff_missing_bg": "#e5e7eb",
    "diff_head_bg": "#e7edf4",
    "diff_num_bg": "#edf1f5",
    "diff_num_fg": "#64748b",
}

_CSS_TOKEN_PAIRS: tuple[tuple[str, str], ...] = (
    ("--fw-bg", "bg"),
    ("--fw-surface", "surface"),
    ("--fw-surface-alt", "surface_alt"),
    ("--fw-sidebar-bg", "sidebar_bg"),
    ("--fw-border", "border"),
    ("--fw-text", "text"),
    ("--fw-text-muted", "text_muted"),
    ("--fw-accent", "accent"),
    ("--fw-accent-hover", "accent_hover"),
    ("--fw-accent-soft", "accent_soft"),
    ("--fw-success", "success"),
    ("--fw-warning", "warning"),
    ("--fw-danger", "danger"),
    ("--fw-info", "info"),
    ("--fw-hover", "hover"),
    ("--fw-selected", "selected"),
    ("--fw-code-bg", "code_bg"),
    ("--fw-sidebar-toggle", "sidebar_toggle"),
    ("--fw-diff-del-fg", "diff_del_fg"),
    ("--fw-diff-ins-fg", "diff_ins_fg"),
    ("--fw-code-comment-fg", "code_comment_fg"),
    ("--fw-code-tag-fg", "code_tag_fg"),
    ("--fw-code-attr-fg", "code_attr_fg"),
    ("--fw-code-str-fg", "code_str_fg"),
    ("--fw-diff-added-bg", "diff_added_bg"),
    ("--fw-diff-added-fg", "diff_added_fg"),
    ("--fw-diff-removed-bg", "diff_removed_bg"),
    ("--fw-diff-removed-fg", "diff_removed_fg"),
    ("--fw-diff-modified-bg", "diff_modified_bg"),
    ("--fw-diff-modified-fg", "diff_modified_fg"),
    ("--fw-diff-missing-bg", "diff_missing_bg"),
)

_TONE_MAP: dict[str, str] = {
    "allow": "allow",
    "success": "allow",
    "deny": "deny",
    "danger": "deny",
    "warn": "warn",
    "warning": "warn",
    "info": "info",
    "neutral": "neutral",
}


def get_native_theme_mode() -> str:
    """Return active Streamlit native theme ('light' or 'dark'), defaulting safely to 'dark'."""
    try:
        theme_type = getattr(getattr(st.context, "theme", None), "type", None)
        if theme_type in ("light", "dark"):
            return theme_type
    except Exception:
        pass
    return "dark"


def get_theme_mode() -> str:
    """Return active theme ('light' or 'dark'), honoring sidebar override and native menu changes."""
    native = get_native_theme_mode()
    try:
        if (
            "theme_override" not in st.session_state
            and not st.session_state.get("_theme_loaded_from_disk")
        ):
            st.session_state["_theme_loaded_from_disk"] = True
            from utils.user_settings import load_settings

            saved_theme = load_settings().get("theme")
            if saved_theme in ("light", "dark"):
                st.session_state["theme_override"] = saved_theme
        last_native = st.session_state.get("_last_native_theme")
        if last_native is not None and last_native != native:
            st.session_state.pop("theme_override", None)
        st.session_state["_last_native_theme"] = native
        override = st.session_state.get("theme_override")
        if override in ("light", "dark"):
            return override
    except Exception:
        pass
    return native


def set_theme_mode(mode: str) -> None:
    """Set the active theme override in session state and persist it to disk."""
    if mode not in ("light", "dark"):
        return
    try:
        st.session_state["theme_override"] = mode
    except Exception:
        pass
    from utils.user_settings import save_settings

    save_settings({"theme": mode})


def get_palette(mode: str | None = None) -> dict[str, str]:
    """Return the color token dictionary for the active or specified theme."""
    resolved = mode if mode in ("light", "dark") else get_theme_mode()
    return dict(_LIGHT_PALETTE if resolved == "light" else _DARK_PALETTE)


def _styles_css_path() -> Path:
    """Resolve assets/styles.css cleanly in both source and PyInstaller runs."""
    base_dir = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parents[1]))
    return base_dir / "assets" / "styles.css"


@st.cache_data(show_spinner=False)
def _load_static_css() -> str:
    """Load the static CSS rules from assets/styles.css once per process."""
    return _styles_css_path().read_text(encoding="utf-8")


@st.cache_data(show_spinner=False)
def build_app_css(mode: str) -> str:
    """Build the single global <style> payload combining :root theme tokens and static CSS."""
    pal = get_palette(mode)
    token_lines = "\n    ".join(f"{css_var}: {pal[key]};" for css_var, key in _CSS_TOKEN_PAIRS)
    static_css = _load_static_css()
    return f"<style>\n:root {{\n    {token_lines}\n}}\n{static_css}\n</style>"


def inject_css() -> None:
    """Inject the unified application stylesheet once per run for the active theme."""
    st.html(build_app_css(get_theme_mode()))


@st.cache_data(show_spinner=False)
def build_raw_compare_iframe_css(mode: str) -> str:
    """Build a self-contained <style> block for iframe-isolated raw comparison views."""
    pal = get_palette(mode)
    return (
        "<style>"
        "*{box-sizing:border-box}"
        "html,body{overscroll-behavior:none}"
        f"body{{margin:0;background:{pal['surface']};color:{pal['text']};font:13px Consolas,monospace}}"
        f".scroll{{height:720px;overflow:auto;overscroll-behavior:none;border:1px solid {pal['border']}}}"
        ".pair,.head{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr)}"
        f".head{{position:sticky;top:0;z-index:1;background:{pal['diff_head_bg']};font-weight:bold;color:{pal['text']}}}"
        f".head div{{padding:10px;overflow-wrap:anywhere;border-right:1px solid {pal['border']}}}"
        f".line{{display:flex;min-height:21px;border-right:1px solid {pal['border']};line-height:1.5}}"
        f".num{{flex:0 0 52px;text-align:right;padding:0 8px;color:{pal['diff_num_fg']};background:{pal['diff_num_bg']};user-select:none}}"
        ".code{white-space:pre-wrap;overflow-wrap:anywhere;min-width:0;padding:0 6px}"
        f".added{{background:{pal['diff_added_bg']};color:{pal['diff_added_fg']}}}"
        f".removed{{background:{pal['diff_removed_bg']};color:{pal['diff_removed_fg']}}}"
        f".modified{{background:{pal['diff_modified_bg']};color:{pal['diff_modified_fg']}}}"
        f".missing{{background:{pal['diff_missing_bg']}}}"
        "</style>"
    )


_DARK_INTERFACE_CATEGORY_COLORS: dict[str, tuple[str, str]] = {
    "zone": ("#382266", "#e9d5ff"),
    "aggregate": ("#14385c", "#93c5fd"),
    "subinterface": ("#134230", "#6ee7b7"),
    "disabled": ("#4d1c24", "#fca5a5"),
    "ha": ("#3d2f18", "#fde68a"),
}

_LIGHT_INTERFACE_CATEGORY_COLORS: dict[str, tuple[str, str]] = {
    "zone": ("#ede9fe", "#4c1d95"),
    "aggregate": ("#dbeafe", "#1e3a8a"),
    "subinterface": ("#d1fae5", "#065f46"),
    "disabled": ("#fee2e2", "#991b1b"),
    "ha": ("#fef3e2", "#92400e"),
}


def get_interface_category_colors(mode: str | None = None) -> dict[str, tuple[str, str]]:
    """Return high-contrast (bg, fg) pairs for interface categories in the active theme."""
    resolved = mode if mode in ("light", "dark") else get_theme_mode()
    return dict(
        _LIGHT_INTERFACE_CATEGORY_COLORS
        if resolved == "light"
        else _DARK_INTERFACE_CATEGORY_COLORS
    )


def _tone_cls(tone: str) -> str:
    return _TONE_MAP.get(tone, "info")


def _highlight_html(text: str, query: str) -> str:
    """Escape text and wrap case-insensitive query occurrences in <mark class='tsf-highlight'>."""
    if not query:
        return escape(text)
    safe_q = re.escape(query)
    parts = re.split(f"({safe_q})", text, flags=re.IGNORECASE)
    out = []
    q_low = query.lower()
    for part in parts:
        if part.lower() == q_low:
            out.append(f'<mark class="tsf-highlight">{escape(part)}</mark>')
        else:
            out.append(escape(part))
    return "".join(out)


def render_kv(
    label: str,
    value: str,
    *,
    label_hint: str = "",
    value_tone: str | None = None,
) -> None:
    """Render a compact key-value row using CSS classes."""
    hint_html = f" <small>({escape(label_hint)})</small>" if label_hint else ""
    val_cls = "fw-kv-val"
    if value_tone == "warn":
        val_cls = "fw-kv-val fw-kv-val-warn"
    elif value_tone == "ok":
        val_cls = "fw-kv-val fw-kv-val-ok"
    st.markdown(
        f'<div class="fw-kv-row">'
        f'<span class="fw-kv-label">{escape(str(label))}{hint_html}</span>'
        f'<b class="{val_cls}">{escape(str(value))}</b>'
        f"</div>",
        unsafe_allow_html=True,
    )


def render_toggle(label: str, val: str) -> None:
    """Render a compact enabled/disabled status row."""
    on = str(val).lower() in ("yes", "enable", "enabled", "true", "1", "on")
    cls = "fw-status-on" if on else "fw-status-off"
    txt = "Enabled" if on else "Disabled"
    st.markdown(
        f'<div class="fw-kv-row">'
        f'<span class="fw-kv-label">{escape(str(label))}</span>'
        f'<span class="{cls}">{txt}</span>'
        f"</div>",
        unsafe_allow_html=True,
    )


def render_toggle_inline(label: str, val: str, hint: str = "") -> None:
    """Render an inline label + Enabled/Disabled status + optional muted hint."""
    on = str(val).lower() in ("yes", "enable", "enabled", "true", "1", "on")
    cls = "fw-status-on" if on else "fw-status-off"
    txt = "Enabled" if on else "Disabled"
    hint_html = f' <span class="fw-inline-hint">({escape(hint)})</span>' if hint else ""
    st.markdown(
        f'<div>{escape(label)}: <span class="{cls}">{txt}</span>{hint_html}</div>',
        unsafe_allow_html=True,
    )


def render_section_heading(title: str, subtitle: str = "") -> None:
    """Render a compact section heading with a theme accent bar."""
    sub_html = (
        f'<span class="fw-sec-sub">{escape(subtitle)}</span>' if subtitle else ""
    )
    st.markdown(
        f'<div class="fw-sec-heading">'
        f'<span class="fw-sec-title">{escape(str(title))}</span>'
        f"{sub_html}"
        f"</div>",
        unsafe_allow_html=True,
    )


def render_badge(label: str, tone: str = "info") -> str:
    """Return HTML for a compact themed pill badge."""
    return f'<span class="fw-badge fw-badge-{_tone_cls(tone)}">{escape(str(label))}</span>'


def render_badge_row(badges: Iterable[tuple[str, str]], *, spacer: str = "sm") -> None:
    """Render a horizontal flex row of pill badges."""
    items = list(badges)
    if not items:
        return
    badges_html = "".join(render_badge(label, tone) for label, tone in items)
    extra = " fw-spacer-md" if spacer == "md" else ""
    st.markdown(
        f'<div class="fw-badge-row{extra}">{badges_html}</div>',
        unsafe_allow_html=True,
    )


def render_badge_card(title: str, badges: Iterable[tuple[str, str]]) -> None:
    """Render a compact card containing status/feature pill badges."""
    badge_html = "".join(render_badge(label, tone) for label, tone in badges)
    st.markdown(
        f'<div class="fw-card fw-card-compact">'
        f'<div class="fw-card-title fw-card-title-mb">{escape(str(title))}</div>'
        f'<div class="fw-badge-row">{badge_html}</div>'
        f"</div>",
        unsafe_allow_html=True,
    )


def render_kv_badge(label: str, badge_label: str, tone: str = "info") -> None:
    """Render a key-value row whose value is a themed pill badge."""
    st.markdown(
        f'<div class="fw-kv-row">'
        f'<span class="fw-kv-label">{escape(str(label))}</span>'
        f"{render_badge(badge_label, tone)}"
        f"</div>",
        unsafe_allow_html=True,
    )


def render_status_card(title: str, detail: str = "", tone: str = "info") -> None:
    """Render a compact bordered status card."""
    cls = _tone_cls(tone)
    detail_html = (
        f'<div class="fw-status-card-detail">{escape(str(detail))}</div>'
        if detail
        else ""
    )
    st.markdown(
        f'<div class="fw-status-card fw-status-card-{cls}">'
        f'<div class="fw-status-card-title">{escape(str(title))}</div>'
        f"{detail_html}"
        f"</div>",
        unsafe_allow_html=True,
    )


def render_hero_card(title: str, value: str, subtitle: str = "") -> None:
    """Render a prominent accent-bordered identity card for overview headers."""
    sub_html = (
        f'<div class="fw-card-sub">{escape(str(subtitle))}</div>'
        if subtitle
        else ""
    )
    st.markdown(
        f'<div class="fw-card fw-card-accent">'
        f'<div class="fw-card-title">{escape(str(title))}</div>'
        f'<div class="fw-card-value">{escape(str(value))}</div>'
        f"{sub_html}"
        f"</div>",
        unsafe_allow_html=True,
    )


def render_kv_card(title: str, rows: list[tuple[str, str]]) -> None:
    """Render a titled card containing compact key-value rows (avoids metric truncation)."""
    rows_html = "".join(
        f'<div class="fw-kv-row">'
        f'<span class="fw-kv-label">{escape(str(label))}</span>'
        f'<b class="fw-kv-val">{escape(str(value))}</b>'
        f"</div>"
        for label, value in rows
    )
    st.markdown(
        f'<div class="fw-card fw-card-compact">'
        f'<div class="fw-card-title fw-card-title-mb">{escape(str(title))}</div>'
        f"{rows_html}"
        f"</div>",
        unsafe_allow_html=True,
    )


def render_audit_card(
    title: str,
    subtitle: str,
    badge_text: str,
    badge_tone: str,
    rows: Iterable[dict[str, str]],
) -> None:
    """Render a titled card with a header badge and key-value rows."""
    badge_html = render_badge(badge_text, badge_tone)
    rows_html = "".join(
        f'<div class="fw-kv-row">'
        f'<span class="fw-kv-label">{escape(str(row["label"]))}</span>'
        f'<b class="fw-kv-val">{escape(str(row["value"]))}</b>'
        f"</div>"
        for row in rows
    )
    st.markdown(
        f'<div class="fw-card">'
        f'<div class="fw-card-header-row">'
        f'<div>'
        f'<div class="fw-card-title fw-card-title-tight">{escape(str(title))}</div>'
        f'<div class="fw-card-sub fw-card-sub-tight">{escape(str(subtitle))}</div>'
        f"</div>"
        f"{badge_html}"
        f"</div>"
        f"{rows_html}"
        f"</div>",
        unsafe_allow_html=True,
    )


def render_color_legend(
    items: list[tuple[str, str | tuple[str, str]]], align: str = "flex-end"
) -> None:
    """Render a compact inline color swatch legend."""
    align_cls = {
        "flex-start": "fw-legend-start",
        "center": "fw-legend-center",
    }.get(align, "fw-legend-end")
    chips = []
    for label, color in items:
        if isinstance(color, tuple):
            bg, fg = color
            border = f"{fg}88"
            chip_style = f' style="color:{escape(fg)}"'
        else:
            bg = color
            border = "var(--fw-border)"
            chip_style = ""
        chips.append(
            f'<span class="fw-legend-chip"{chip_style}>'
            f'<span class="fw-legend-swatch" style="background:{escape(bg)};border-color:{escape(border)}"></span>'
            f"{escape(str(label))}</span>"
        )
    st.markdown(
        f'<div class="fw-legend {align_cls}">{"".join(chips)}</div>',
        unsafe_allow_html=True,
    )


_DIFF_CARD_ACCENT = {"Added": "#16A34A", "Removed": "#DC2626", "Modified": "#D97706", "Unchanged": "#64748B"}
_DIFF_CARD_ICON = {"Added": "+", "Removed": "\u2212", "Modified": "~", "Unchanged": "="}


def render_diff_summary_cards(counts) -> None:
    """Colour-coded comparison status cards; Unchanged is de-emphasised."""
    cards = []
    for status, color in _DIFF_CARD_ACCENT.items():
        muted = status == "Unchanged"
        cards.append(
            f"<div style='flex:1;min-width:140px;padding:.75rem 1rem;border-radius:12px;"
            f"border:1px solid {color}40;border-left:5px solid {color};"
            f"background:{color}{'0D' if muted else '1A'};opacity:{.75 if muted else 1}'>"
            f"<div style='font-size:.75rem;letter-spacing:.06em;text-transform:uppercase;"
            f"color:{color};font-weight:600'>{_DIFF_CARD_ICON[status]} {status}</div>"
            f"<div style='font-size:{'1.4rem' if muted else '1.9rem'};font-weight:700;"
            f"line-height:1.3'>{int(counts.get(status, 0)):,}</div></div>"
        )
    st.markdown(
        "<div style='display:flex;gap:.75rem;flex-wrap:wrap;margin:.5rem 0'>" + "".join(cards) + "</div>",
        unsafe_allow_html=True,
    )


def render_centered_caption(text: str) -> None:
    """Render a muted, centred one-line caption (e.g. pagination summary)."""
    st.markdown(
        f"<div style='text-align:center;opacity:.75;font-size:.9rem'>{escape(str(text))}</div>",
        unsafe_allow_html=True,
    )


def render_label_upper(text: str) -> None:
    """Render a compact uppercase form field label."""
    st.markdown(
        f'<p class="fw-label-upper">{escape(str(text))}</p>',
        unsafe_allow_html=True,
    )


def render_table_title(title: str) -> None:
    """Render a compact table heading."""
    st.markdown(
        f'<div class="fw-table-title">{escape(str(title))}</div>',
        unsafe_allow_html=True,
    )


def render_spacer(size: str = "sm") -> None:
    """Render a small vertical spacer using native Streamlit spacing."""
    st.space("medium" if size == "md" else "small")


def render_page_header(title: str, segments: Iterable[tuple[str, bool]] = ()) -> None:
    """Render a page header with optional bold-accented subtitle segments."""
    body_parts = [
        f"<b>{escape(text)}</b>" if bold else escape(text)
        for text, bold in segments
    ]
    sub_html = f'<div class="fw-callout">{"".join(body_parts)}</div>' if body_parts else ""
    st.markdown(
        f'<div class="fw-page-title">{escape(title)}</div>{sub_html}',
        unsafe_allow_html=True,
    )


def render_callout(segments: Iterable[tuple[str, bool]]) -> None:
    """Render a compact muted callout line using native st.caption()."""
    parts = []
    for text, bold in segments:
        if bold and text.strip():
            lead = text[: len(text) - len(text.lstrip())]
            trail = text[len(text.rstrip()) :]
            parts.append(f"{lead}**{text.strip()}**{trail}")
        else:
            parts.append(text)
    st.caption("".join(parts))


def render_tile_badge(
    label: str,
    badge_label: str,
    tone: str = "info",
    *,
    container=None,
) -> None:
    """Render a centered label + pill badge tile (used for permission matrices)."""
    target = container or st
    target.markdown(
        f'<div class="fw-perm-tile">'
        f'<div class="fw-perm-tile-label">{escape(str(label))}</div>'
        f"{render_badge(badge_label, tone)}</div>",
        unsafe_allow_html=True,
    )


def render_mode_tile(label: str, active: bool = False, *, container=None) -> None:
    """Render a read-only mode indicator tile."""
    target = container or st
    cls = "fw-mode-tile fw-mode-tile-active" if active else "fw-mode-tile"
    suffix = "  ✓" if active else ""
    target.markdown(
        f'<div class="{cls}">{escape(str(label))}{suffix}</div>',
        unsafe_allow_html=True,
    )


def render_proto_tile(proto: str, enabled: bool, *, container=None) -> None:
    """Render an ON/OFF protocol status tile."""
    target = container or st
    cls = "fw-proto-tile fw-proto-tile-on" if enabled else "fw-proto-tile fw-proto-tile-off"
    state = "ON" if enabled else "OFF"
    target.markdown(
        f'<div class="{cls}">{escape(str(proto))}<br>'
        f'<span class="fw-proto-tile-sub">{state}</span></div>',
        unsafe_allow_html=True,
    )


def render_pill_toggle_display(options: Iterable[tuple[str, bool, str]]) -> None:
    """Render a segmented pill display for mutually exclusive configuration modes."""
    pills = []
    for label, active, active_tone in options:
        if active:
            cls = "fw-pill fw-pill-active-accent" if active_tone == "accent" else "fw-pill fw-pill-active-info"
        else:
            cls = "fw-pill"
        pills.append(f'<span class="{cls}">{escape(str(label))}</span>')
    st.markdown(
        f'<div class="fw-pill-group">{"".join(pills)}</div>',
        unsafe_allow_html=True,
    )


def render_policy_match_card(
    fields: Iterable[tuple[str, str, str]],
    *,
    is_accept: bool = True,
    title: str = "First Matching Policy",
) -> None:
    """Render a matched firewall policy summary card."""
    card_cls = "fw-status-card-allow" if is_accept else "fw-status-card-deny"
    eye_cls = "fw-policy-eyebrow-allow" if is_accept else "fw-policy-eyebrow-deny"
    items_html = []
    for label, value, emphasis in fields:
        val_cls = "fw-policy-field-val"
        if emphasis == "lg":
            val_cls += " fw-policy-field-val-lg"
        elif emphasis == "md":
            val_cls += " fw-policy-field-val-md"
        elif emphasis == "action":
            val_cls += " fw-policy-field-val-lg " + (
                "fw-policy-field-val-allow" if is_accept else "fw-policy-field-val-deny"
            )
        items_html.append(
            f'<div><div class="fw-policy-field-label">{escape(str(label))}</div>'
            f'<div class="{val_cls}">{escape(str(value))}</div></div>'
        )
    st.markdown(
        f'<div class="fw-status-card {card_cls} fw-policy-card">'
        f'<div class="fw-policy-eyebrow {eye_cls}">{escape(title)}</div>'
        f'<div class="fw-policy-grid">{"".join(items_html)}</div>'
        f"</div>",
        unsafe_allow_html=True,
    )


def render_policy_deny_card(title: str, detail_lines: Iterable[str]) -> None:
    """Render an implicit-deny policy lookup card."""
    body = "<br>".join(escape(line) for line in detail_lines)
    st.markdown(
        f'<div class="fw-status-card fw-status-card-deny fw-policy-card">'
        f'<div class="fw-policy-deny-title">{escape(title)}</div>'
        f'<div class="fw-policy-deny-body">{body}</div>'
        f"</div>",
        unsafe_allow_html=True,
    )


def render_connection_row(arrow: str, flags: str, line: str | int) -> None:
    """Render one row of an observed TCP sequence diagram."""
    st.markdown(
        f'<div class="fw-conn-row">'
        f'<span class="fw-conn-cell">A</span>'
        f'<span class="fw-conn-cell"><strong>{escape(arrow)} {escape(flags)}</strong>'
        f"<br><small>Line {escape(str(line))}</small></span>"
        f'<span class="fw-conn-cell">B</span>'
        f"</div>",
        unsafe_allow_html=True,
    )


def render_diff_table(
    rows: Iterable[dict[str, str]],
    old_header: str = "Old configuration",
    new_header: str = "New configuration",
) -> None:
    """Render a side-by-side structured comparison table using theme CSS classes."""
    status_cls = {
        "Added": "fw-diff-added",
        "Removed": "fw-diff-removed",
        "Modified": "fw-diff-modified",
        "Unchanged": "fw-diff-unchanged",
    }

    def _cell(value: str, status: str, missing: bool = False) -> str:
        cls = "fw-diff-missing" if missing else status_cls.get(status, "fw-diff-unchanged")
        return f'<td class="fw-diff-cell {cls}">{escape(value or "—")}</td>'

    body = []
    for row in rows:
        status = str(row.get("Status", "Unchanged"))
        label = escape(f'{row.get("Path", "")} / {row.get("Field", "")}')
        body.append(
            f'<tr><td colspan="2" class="fw-diff-hdr">{escape(status)} · {label}</td></tr>'
            f'<tr>{_cell(str(row.get("Before", "")), status, status == "Added")}'
            f'{_cell(str(row.get("After", "")), status, status == "Removed")}</tr>'
        )
    st.markdown(
        f'<div class="fw-diff-wrap"><table class="fw-diff-table">'
        f"<thead><tr><th>{escape(old_header)}</th><th>{escape(new_header)}</th></tr></thead>"
        f'<tbody>{"".join(body)}</tbody></table></div>',
        unsafe_allow_html=True,
    )


def render_log_status_row(label: str, enabled: bool, hint: str = "") -> None:
    """Render a log settings ON/OFF row."""
    hint_html = f'<div class="fw-log-row-hint">{escape(hint)}</div>' if hint else ""
    badge = render_badge("ON" if enabled else "OFF", "allow" if enabled else "deny")
    st.markdown(
        f'<div class="fw-log-row">'
        f'<div><div class="fw-log-row-title">{escape(label)}</div>{hint_html}</div>'
        f"{badge}</div>",
        unsafe_allow_html=True,
    )


def render_log_category_row(label: str, levels: Iterable[str], chosen: str) -> None:
    """Render a threat-weight severity selector strip."""
    pills = []
    for lv in levels:
        slug = lv.lower()
        active_cls = " is-active" if lv == chosen else ""
        pills.append(
            f'<span class="fw-log-lvl fw-log-lvl-{escape(slug)}{active_cls}">{escape(lv)}</span>'
        )
    st.markdown(
        f'<div class="fw-log-row">'
        f'<span class="fw-log-row-title">{escape(label)}</span>'
        f'<div class="fw-log-lvl-list">{"".join(pills)}</div></div>',
        unsafe_allow_html=True,
    )


def render_log_risk_card(
    name: str, value: str, level_key: str, *, container=None
) -> None:
    """Render a threat-weight risk summary card."""
    target = container or st
    slug = level_key.lower() if level_key.lower() in ("low", "medium", "high", "critical") else "low"
    target.markdown(
        f'<div class="fw-log-risk-card fw-log-risk-{slug}">'
        f'<div class="fw-log-risk-val">{escape(str(value))}</div>'
        f'<div class="fw-log-risk-name">{escape(name)}</div></div>',
        unsafe_allow_html=True,
    )


def render_auth_header(
    title: str = "Firewall Config Reader",
    subtitle: str = "Authentication required",
    icon: str = "🔒",
) -> None:
    """Render the authentication prompt header card."""
    st.markdown(
        f'<div class="fw-auth-card">'
        f'<div class="fw-auth-icon">{escape(icon)}</div>'
        f'<h2 class="fw-auth-title">{escape(title)}</h2>'
        f'<p class="fw-auth-sub">{escape(subtitle)}</p>'
        f"</div>",
        unsafe_allow_html=True,
    )


def render_sidebar_brand(
    title: str = "Firewall Config Reader",
    subtitle: str = "Analysis Workbench",
) -> None:
    """Render the sticky sidebar brand header."""
    st.markdown(
        f'<div class="fw-brand-sidebar">'
        f'<div class="product-mark">F<span>/</span></div>'
        f"<div>"
        f'<div class="fw-brand-title">{escape(title)}</div>'
        f'<div class="fw-brand-sub">{escape(subtitle)}</div>'
        f"</div></div>",
        unsafe_allow_html=True,
    )


def render_sidebar_label(label: str) -> None:
    """Render a compact uppercase sidebar section label."""
    st.markdown(
        f'<div class="fw-sidebar-label">{escape(label)}</div>',
        unsafe_allow_html=True,
    )


def render_loaded_file_badge(
    vendor: str, display_name: str, icon_b64: str | None = None
) -> None:
    """Render the loaded config / TSF archive card in the sidebar."""
    icon_html = (
        f'<img src="data:image/png;base64,{icon_b64}" alt="{escape(vendor)} logo">'
        if icon_b64
        else ""
    )
    safe_name = escape(str(display_name))
    st.markdown(
        f'<div class="fw-loaded-card">'
        f'<div class="fw-loaded-vendor">{icon_html}{escape(vendor)}</div>'
        f'<div class="fw-loaded-file" title="{safe_name}">{safe_name}</div>'
        f"</div>",
        unsafe_allow_html=True,
    )


def render_landing_hero() -> None:
    """Render the workspace landing hero banner."""
    st.markdown(
        """
    <div class="workspace-hero">
      <div class="hero-copy"><div class="eyebrow">01 / CONFIGURATION INTELLIGENCE</div>
      <h1>See beyond<br><span>the configuration.</span></h1>
      <p>Inspect firewall backups, explore technical support archives and make sense of diagnostic evidence.</p>
      <div class="hero-tags"><span>Multi-vendor</span><span>Evidence-first</span><span>Read-only analysis</span></div></div>
      <div class="hero-art" aria-hidden="true"><svg viewBox="0 0 320 230" xmlns="http://www.w3.org/2000/svg">
      <g fill="none" stroke="#b7a5ff" stroke-width="1.2" opacity=".65"><circle cx="160" cy="115" r="90"/><circle cx="160" cy="115" r="64" stroke-dasharray="4 7"/><path d="M160 25V205M70 115H250M96 51L224 179M96 179L224 51"/><path d="M25 40H80L160 115L280 42M35 190H80L160 115L280 190"/></g>
      <g fill="#a7f3d0"><circle cx="25" cy="40" r="4"/><circle cx="280" cy="42" r="4"/><circle cx="35" cy="190" r="4"/><circle cx="280" cy="190" r="4"/></g>
      <rect x="125" y="80" width="70" height="70" rx="18" fill="#29223e" stroke="#c4b5fd" stroke-width="2"/><path d="M160 94L178 101V115C178 127 168 134 160 138C152 134 142 127 142 115V101Z" fill="none" stroke="#a7f3d0" stroke-width="2.5"/><path d="M151 115L157 121L169 109" fill="none" stroke="#a7f3d0" stroke-width="2.5"/>
      </svg><div class="art-label">CONFIG / LOG / EVIDENCE</div></div>
    </div>
    """,
        unsafe_allow_html=True,
    )


def render_source_card(
    mark: str,
    name: str,
    description: str,
    formats: str,
    logo_b64: str | None = None,
) -> None:
    """Render one supported-source card on the landing screen."""
    if logo_b64:
        alt = "Palo Alto Networks" if mark == "PA" else "FortiGate"
        mark_html = f'<div class="vendor-logo"><img src="data:image/png;base64,{logo_b64}" alt="{alt} logo"></div>'
    else:
        mark_html = f'<div class="source-mark">{escape(mark)}</div>'
    st.markdown(
        f'<div class="source-card source-{escape(mark.lower())}">'
        f'<div class="source-card-head">{mark_html}<h3>{escape(name)}</h3></div>'
        f"<p>{escape(description)}</p>"
        f'<span class="source-format">{escape(formats)}</span>'
        f"</div>",
        unsafe_allow_html=True,
    )


def render_empty_state(icon: str, message: str, *, bold_suffix: str = "") -> None:
    """Render a centered empty-state message box."""
    suffix_html = f" <b>{escape(bold_suffix)}</b>" if bold_suffix else ""
    st.markdown(
        f'<div class="tsf-empty">'
        f'<div class="tsf-empty-icon">{escape(icon)}</div>'
        f"{escape(message)}{suffix_html}</div>",
        unsafe_allow_html=True,
    )


def render_tsf_header(total_files: int) -> None:
    """Render the TSF Explorer page header banner."""
    st.markdown(
        f'<div class="tsf-header">'
        f'<span class="tsf-header-icon">🗂️</span>'
        f'<span class="tsf-header-title">TSF Explorer</span>'
        f'<span class="tsf-badge">Palo Alto Technical Support File</span>'
        f'<span class="tsf-stats">{total_files:,} files indexed</span>'
        f"</div>",
        unsafe_allow_html=True,
    )


def render_tsf_panel_title(title: str) -> None:
    """Render a TSF Explorer panel heading."""
    st.markdown(
        f'<div class="tsf-panel-title">{escape(title)}</div>',
        unsafe_allow_html=True,
    )


def render_tsf_file_header(file_name: str, breadcrumb: str) -> None:
    """Render the open file name and breadcrumb in TSF Explorer."""
    st.markdown(
        f'<div class="tsf-file-title">📄 {escape(file_name)}</div>'
        f'<div class="tsf-file-sub">{escape(breadcrumb)}</div>',
        unsafe_allow_html=True,
    )


def render_tsf_viewer_meta(meta_text: str) -> None:
    """Render file size / line / page metadata in TSF Explorer."""
    st.markdown(
        f'<div class="tsf-viewer-meta">{escape(meta_text)}</div>',
        unsafe_allow_html=True,
    )


def render_tsf_error(error_text: str) -> None:
    """Render a TSF preview error panel."""
    st.markdown(
        f'<div class="tsf-error-box">🚫 {escape(error_text)}</div>',
        unsafe_allow_html=True,
    )


def render_tsf_code_block(
    page_lines: Iterable[tuple[int, str]],
    *,
    query: str = "",
    jump_line: int = 0,
) -> None:
    """Render paginated TSF file lines with optional match highlights and scroll jump."""
    lines_html = []
    for ln, text in page_lines:
        hl_class = " hl" if (jump_line > 0 and ln == jump_line) else ""
        safe_text = _highlight_html(text, query)
        lines_html.append(
            f'<div class="tsf-line" id="tsf-ln-{ln}">'
            f'<span class="tsf-ln">{ln}</span>'
            f'<span class="tsf-lc{hl_class}">{safe_text}</span>'
            f"</div>"
        )
    scroll_script = ""
    if jump_line > 0:
        scroll_script = (
            f"<script>"
            f"const el = document.getElementById('tsf-ln-{jump_line}');"
            f"if (el) el.scrollIntoView({{block:'center', behavior:'smooth'}});"
            f"</script>"
        )
    st.markdown(
        f'<div class="tsf-code-wrap">{"".join(lines_html)}</div>{scroll_script}',
        unsafe_allow_html=True,
    )


def render_tsf_search_meta(
    count: int, query: str, mode: str, *, limited: bool = False
) -> None:
    """Render the TSF search result count summary."""
    if mode == "filename":
        noun = f'file{"s" if count != 1 else ""}'
        summary = f"🔍 <b>{count}</b> {noun} matching <code>{escape(query)}</code> by filename"
    else:
        noun = f'match{"es" if count != 1 else ""}'
        plus = "+" if limited else ""
        cap_note = "  (showing first 500)" if limited else ""
        summary = (
            f"🔍 <b>{count}{plus}</b> {noun} for <code>{escape(query)}</code> "
            f"in file contents{cap_note}"
        )
    st.markdown(
        f'<div class="tsf-search-meta">{summary}</div>',
        unsafe_allow_html=True,
    )


def render_tsf_result_sub(
    directory: str, size_text: str, *, compact: bool = False
) -> None:
    """Render directory and file-size metadata beneath a TSF search result."""
    cls = "tsf-result-sub" if compact else "tsf-result-group-sub"
    st.markdown(
        f'<div class="{cls}">📂 {escape(directory)} · {escape(size_text)}</div>',
        unsafe_allow_html=True,
    )


def render_tsf_result_line(line_text: str, query: str) -> None:
    """Render a highlighted content-search match line."""
    st.markdown(
        f'<div class="tsf-result-line">{_highlight_html(line_text, query)}</div>',
        unsafe_allow_html=True,
    )


def build_bar_chart(
    data,
    x: str,
    y: str,
    *,
    mode: str | None = None,
    height: int = 280,
    x_title: str | None = None,
    y_title: str | None = None,
    interactive: bool = False,
):
    """Build a theme-aware Altair bar chart with scroll-wheel zoom disabled by default."""
    import altair as alt
    import pandas as pd

    df = data if isinstance(data, pd.DataFrame) else pd.DataFrame(data)
    pal = get_palette(mode)
    chart = (
        alt.Chart(df)
        .mark_bar(
            color=pal["accent"],
            cornerRadiusTopLeft=4,
            cornerRadiusTopRight=4,
        )
        .encode(
            x=alt.X(
                f"{x}:N",
                sort=None,
                title=x if x_title is None else x_title,
                axis=alt.Axis(
                    labelAngle=-35,
                    labelLimit=180,
                    labelColor=pal["text_muted"],
                    titleColor=pal["text"],
                    domainColor=pal["border"],
                    tickColor=pal["border"],
                ),
            ),
            y=alt.Y(
                f"{y}:Q",
                title=y if y_title is None else y_title,
                axis=alt.Axis(
                    labelColor=pal["text_muted"],
                    titleColor=pal["text"],
                    domainColor=pal["border"],
                    tickColor=pal["border"],
                    gridColor=pal["border"],
                    gridOpacity=0.28,
                ),
            ),
            tooltip=[x, y],
        )
        .properties(height=height, background=pal["surface"])
        .configure_view(stroke=pal["border"], strokeOpacity=0.45, fill=pal["surface"])
    )
    return chart.interactive() if interactive else chart


def render_bar_chart(
    data,
    x: str,
    y: str,
    *,
    height: int = 280,
    x_title: str | None = None,
    y_title: str | None = None,
    zoom_key: str | None = None,
) -> None:
    """Render a themed bar chart that preserves page scrolling unless pan/zoom is toggled on."""
    import pandas as pd

    df = data if isinstance(data, pd.DataFrame) else pd.DataFrame(data)
    if df.empty:
        return
    interactive = False
    if zoom_key and len(df) > 25:
        interactive = st.toggle("Enable pan/zoom", value=False, key=zoom_key)
    chart = build_bar_chart(
        df,
        x=x,
        y=y,
        height=height,
        x_title=x_title,
        y_title=y_title,
        interactive=interactive,
    )
    st.altair_chart(chart, theme=None, width="stretch")


def render_dataframe(
    data,
    *,
    style_fn=None,
    map_fn=None,
    map_subset=None,
    height: int | None = None,
    hide_index: bool = True,
    width: str = "stretch",
    max_styler_rows: int = 1000,
    **extra_kwargs,
) -> bool:
    """Render a DataFrame with unified Light/Dark theming and optional cell/row styling."""
    import pandas as pd

    df = data if isinstance(data, pd.DataFrame) else pd.DataFrame(data)
    kw: dict = {"width": width, "hide_index": hide_index, **extra_kwargs}
    if height:
        kw["height"] = height

    needs_theme = get_theme_mode() != get_native_theme_mode()
    use_styler = (
        not df.empty
        and len(df) <= max_styler_rows
        and (needs_theme or style_fn is not None or map_fn is not None)
    )
    if use_styler:
        styler = df.style
        if needs_theme:
            pal = get_palette()
            styler = styler.set_properties(
                **{"background-color": pal["surface"], "color": pal["text"]}
            )
        if style_fn is not None:
            styler = styler.apply(style_fn, axis=1)
        if map_fn is not None:
            if map_subset and all(c in df.columns for c in map_subset):
                styler = styler.map(map_fn, subset=map_subset)
            elif map_subset is None:
                styler = styler.map(map_fn)
        st.dataframe(styler, **kw)
        return True

    st.dataframe(df, **kw)
    return False


def lazy_tabs(labels: list[str], key: str) -> str:
    """Render a horizontal segmented tab selector that evaluates only the active tab."""
    if not labels:
        return ""
    last_key = f"_lt_last_{key}"
    cur = st.session_state.get(key)
    if cur not in labels:
        fb = st.session_state.get(last_key)
        st.session_state[key] = fb if fb in labels else labels[0]
    selected = st.segmented_control(
        key,
        labels,
        key=key,
        label_visibility="collapsed",
    )
    if selected not in labels:
        fb = st.session_state.get(last_key)
        selected = fb if fb in labels else labels[0]
    st.session_state[last_key] = selected
    return selected


class CachedParser:
    """Transparent per-file memoizing wrapper for parser get_* / parse_* calls."""

    def __init__(self, parser):
        object.__setattr__(self, "_parser", parser)
        object.__setattr__(self, "_cache", {})

    @staticmethod
    def _clone(value):
        if isinstance(value, list):
            return list(value)
        if isinstance(value, dict):
            return dict(value)
        return value

    def __getattr__(self, name: str):
        attr = getattr(self._parser, name)
        if not callable(attr) or not name.startswith(("get_", "parse_")):
            return attr

        cache = self._cache

        def _memoized(*args, **kwargs):
            try:
                key = (name, args, tuple(sorted(kwargs.items())))
                hash(key)
            except TypeError:
                return attr(*args, **kwargs)

            if key in cache:
                return self._clone(cache[key])

            result = attr(*args, **kwargs)
            cache[key] = result
            return self._clone(result)

        return _memoized
