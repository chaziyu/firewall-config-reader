"""Centralized theme palette and shared UI components for all views."""

from __future__ import annotations

from html import escape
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


def render_kv(label: str, value: str) -> None:
    """Render a compact key-value row using CSS variables."""
    st.markdown(
        f'<div class="fw-kv-row">'
        f'<span class="fw-kv-label">{escape(str(label))}</span>'
        f'<b class="fw-kv-val">{escape(str(value))}</b>'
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
    tone_map = {
        "allow": "allow",
        "success": "allow",
        "deny": "deny",
        "danger": "deny",
        "warn": "warn",
        "warning": "warn",
        "info": "info",
        "neutral": "neutral",
    }
    cls = tone_map.get(tone, "info")
    return f'<span class="fw-badge fw-badge-{cls}">{escape(str(label))}</span>'


def render_status_card(title: str, detail: str = "", tone: str = "info") -> None:
    """Render a compact bordered status card."""
    tone_map = {
        "allow": "allow",
        "success": "allow",
        "deny": "deny",
        "danger": "deny",
        "warn": "warn",
        "warning": "warn",
        "info": "info",
        "neutral": "neutral",
    }
    cls = tone_map.get(tone, "info")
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
        f'<div class="fw-card" style="border-left:4px solid var(--fw-accent)">'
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
        f'<div class="fw-card" style="padding:12px 14px">'
        f'<div class="fw-card-title" style="margin-bottom:6px">{escape(str(title))}</div>'
        f"{rows_html}"
        f"</div>",
        unsafe_allow_html=True,
    )


def render_color_legend(
    items: list[tuple[str, str | tuple[str, str]]], align: str = "flex-end"
) -> None:
    """Render a compact inline color swatch legend."""
    chips = []
    for label, color in items:
        if isinstance(color, tuple):
            bg, fg = color
            border = f"{fg}88"
            label_color = fg
        else:
            bg = color
            border = "var(--fw-border)"
            label_color = "var(--fw-text-muted)"
        chips.append(
            f'<span style="display:inline-flex;align-items:center;gap:5px;font-size:12px;color:{label_color};white-space:nowrap">'
            f'<span style="width:11px;height:11px;border-radius:3px;background:{bg};border:1px solid {border};display:inline-block"></span>'
            f"{escape(str(label))}</span>"
        )
    st.markdown(
        f'<div style="display:flex;flex-wrap:wrap;justify-content:{align};align-items:center;gap:10px">{"".join(chips)}</div>',
        unsafe_allow_html=True,
    )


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
