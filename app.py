"""
app.py  –  Firewall Config Reader
Unified dual-mode (Light / Dark) cybersecurity workbench UI
"""

import os
import time
import hashlib
from html import escape
from pathlib import Path

import streamlit as st

from views.ui_theme import CachedParser, get_palette, get_theme_mode, set_theme_mode

# ── Page config must be FIRST ────────────────────────────────────────────────
st.set_page_config(
    page_title="Firewall Config Reader",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

UNIFIED_SECTIONS = [
    "Overview",
    "Interfaces",
    "Network",
    "Policies",
    "Objects & Security",
    "VPN & Remote Access",
    "Users & Auth",
    "System & Logging",
]

TSF_SECTIONS = [
    "File Explorer",
    "Smart Search",
    "Health Check",
    "Log Analyzer",
    "Evidence & TAC Bundle",
]


def _hash(pw: str) -> str:
    return hashlib.sha256(pw.encode()).hexdigest()


def require_auth():
    """Simple password gate — set FW_PASSWORD env var to enable."""
    pw_required = os.environ.get("FW_PASSWORD", "")
    if not pw_required:
        return True  # No password set → open access (localhost dev)

    if st.session_state.get("authenticated"):
        return True

    pal = get_palette()
    st.markdown(
        f"""
    <div style="max-width:380px;margin:80px auto;background:{pal['surface']};
                border:1px solid {pal['border']};border-radius:14px;padding:36px">
        <div style="text-align:center;margin-bottom:24px">
            <span style="font-size:40px">🔒</span>
            <h2 style="color:{pal['text']};margin:8px 0 4px">Firewall Config Reader</h2>
            <p style="color:{pal['text_muted']};font-size:13px">Authentication required</p>
        </div>
    </div>
    """,
        unsafe_allow_html=True,
    )

    pw = st.text_input(
        "Password", type="password", key="auth_pw", placeholder="Enter access password"
    )
    if st.button("Sign In", width="stretch"):
        if _hash(pw) == _hash(pw_required):
            st.session_state.authenticated = True
            st.rerun()
        else:
            st.error("❌ Incorrect password.")
            time.sleep(1)  # Brute-force delay
    return False


# ── CSS injection ─────────────────────────────────────────────────────────────
@st.cache_data(show_spinner=False)
def _build_app_css(mode: str) -> str:
    pal = get_palette(mode)

    bg = pal["bg"]
    surface = pal["surface"]
    surface_alt = pal["surface_alt"]
    sidebar_bg = pal["sidebar_bg"]
    border = pal["border"]
    text = pal["text"]
    text_muted = pal["text_muted"]
    accent = pal["accent"]
    accent_hover = pal["accent_hover"]
    accent_soft = pal["accent_soft"]
    success = pal["success"]
    warning = pal["warning"]
    danger = pal["danger"]
    info = pal["info"]
    hover = pal["hover"]
    selected = pal["selected"]
    code_bg = pal["code_bg"]
    sidebar_toggle_color = "#ffffff" if mode == "dark" else "#000000"
    diff_del_fg = "#ff7b72" if mode == "dark" else "#cf222e"
    diff_ins_fg = "#7ee787" if mode == "dark" else "#1a7f37"
    code_comment_fg = "#9b96b4" if mode == "dark" else "#5b5572"
    code_tag_fg = "#a5d6ff" if mode == "dark" else "#0550ae"
    code_attr_fg = "#d2a8ff" if mode == "dark" else "#6f42c1"
    code_str_fg = "#7ee787" if mode == "dark" else "#116329"

    return f"""
    <style>
    :root {{
        --fw-bg: {bg};
        --fw-surface: {surface};
        --fw-surface-alt: {surface_alt};
        --fw-sidebar-bg: {sidebar_bg};
        --fw-border: {border};
        --fw-text: {text};
        --fw-text-muted: {text_muted};
        --fw-accent: {accent};
        --fw-accent-hover: {accent_hover};
        --fw-accent-soft: {accent_soft};
        --fw-success: {success};
        --fw-warning: {warning};
        --fw-danger: {danger};
        --fw-info: {info};
        --fw-hover: {hover};
        --fw-selected: {selected};
        --fw-code-bg: {code_bg};
    }}

    /* ── Root reset ──────────────────────────────────── */
    html, body, [class*="css"] {{
        font-family: 'Inter', 'Segoe UI', system-ui, sans-serif !important;
    }}
    .stApp {{
        background: radial-gradient(ellipse at 95% 0%, {accent}12, transparent 36%), {bg} !important;
        color: {text} !important;
    }}

    /* ── Chrome & main container ─────────────────────── */
    [data-testid="stAppDeployButton"],
    footer {{
        display: none !important;
        visibility: hidden !important;
    }}
    #MainMenu {{
        visibility: visible !important;
    }}
    header,
    [data-testid="stHeader"],
    [data-testid="stToolbar"],
    [data-testid="stToolbarActions"] {{
        background: transparent !important;
        pointer-events: none !important;
    }}
    header button,
    header a,
    [data-testid="stHeader"] button,
    [data-testid="stHeader"] a,
    [data-testid="stMainMenu"],
    [data-testid="stExpandSidebarButton"],
    [data-testid="stStatusWidget"] {{
        pointer-events: auto !important;
    }}
    .block-container,
    [data-testid="stMainBlockContainer"] {{
        width: 100% !important;
        max-width: 1600px !important;
        margin-left: auto !important;
        margin-right: auto !important;
        padding: 0.75rem clamp(1rem, 2.5vw, 2rem) 2rem !important;
    }}

    /* ── Sidebar ─────────────────────────────────────── */
    [data-testid="stSidebar"] {{
        background: {sidebar_bg} !important;
        border-right: 1px solid {border} !important;
        height: 100% !important;
        display: flex !important;
        flex-direction: column !important;
    }}
    [data-testid="stSidebar"][aria-expanded="true"] {{
        min-width: 264px !important;
        max-width: 284px !important;
    }}
    [data-testid="stSidebar"][aria-expanded="false"] {{
        min-width: 0 !important;
        border-right: none !important;
    }}
    [data-testid="stSidebarHeader"] {{
        position: absolute !important;
        top: 0.55rem !important;
        right: 0.5rem !important;
        z-index: 25 !important;
        width: auto !important;
        height: auto !important;
        min-height: 0 !important;
        padding: 0 !important;
        margin: 0 !important;
        background: transparent !important;
    }}
    [data-testid="stSidebarHeader"] button,
    [data-testid="stSidebarCollapseButton"],
    [data-testid="stSidebarCollapseButton"] button,
    [data-testid="stExpandSidebarButton"],
    [data-testid="stExpandSidebarButton"] button,
    [data-testid="stSidebarCollapsedControl"],
    [data-testid="stSidebarCollapsedControl"] button {{
        color: {sidebar_toggle_color} !important;
        opacity: 1 !important;
        visibility: visible !important;
    }}
    [data-testid="stSidebarHeader"] button span,
    [data-testid="stSidebarCollapseButton"] span,
    [data-testid="stExpandSidebarButton"] span,
    [data-testid="stSidebarCollapsedControl"] span {{
        color: {sidebar_toggle_color} !important;
    }}
    [data-testid="stSidebarHeader"] button svg,
    [data-testid="stSidebarCollapseButton"] svg,
    [data-testid="stExpandSidebarButton"] svg,
    [data-testid="stSidebarCollapsedControl"] svg {{
        color: {sidebar_toggle_color} !important;
        fill: {sidebar_toggle_color} !important;
    }}
    [data-testid="stSidebarHeader"] button:hover,
    [data-testid="stSidebarCollapseButton"] button:hover,
    button[data-testid="stExpandSidebarButton"]:hover,
    [data-testid="stExpandSidebarButton"] button:hover,
    [data-testid="stSidebarCollapsedControl"] button:hover {{
        background: {hover} !important;
        color: {sidebar_toggle_color} !important;
    }}
    [data-testid="stSidebar"] [data-testid="stSidebarContent"] {{
        position: relative !important;
        box-sizing: border-box !important;
        padding: 0.5rem 0.75rem 0.75rem !important;
        display: flex !important;
        flex-direction: column !important;
        flex: 1 1 auto !important;
        height: 100% !important;
        min-height: 0 !important;
        overflow-y: auto !important;
        overflow-x: hidden !important;
        scrollbar-gutter: auto !important;
    }}
    [data-testid="stSidebarUserContent"] {{
        flex: 1 0 auto !important;
        display: flex !important;
        flex-direction: column !important;
        padding: 0 !important;
    }}
    [data-testid="stSidebarUserContent"] > div,
    [data-testid="stSidebarUserContent"] > [data-testid="stVerticalBlock"],
    [data-testid="stSidebarUserContent"] > div > [data-testid="stVerticalBlock"] {{
        flex: 1 0 auto !important;
        display: flex !important;
        flex-direction: column !important;
        gap: 0.45rem !important;
    }}
    [data-testid="stSidebar"] [data-testid="stMarkdownContainer"],
    [data-testid="stSidebar"] [data-testid="stMarkdownContainer"] p {{
        margin-bottom: 0 !important;
    }}
    .st-key-sidebar_footer {{
        flex: 0 0 auto !important;
        margin-top: auto !important;
        padding-top: 8px !important;
        border-top: 1px solid {border} !important;
    }}
    .st-key-sidebar_footer [data-testid="stVerticalBlock"] {{
        flex: 0 0 auto !important;
        gap: 0.45rem !important;
    }}
    [data-testid="stSidebar"] hr {{
        margin: 0.35rem 0 !important;
        border-color: {border} !important;
    }}
    [data-testid="stSidebar"] .stButton button {{
        min-height: 30px !important;
        padding: 4px 10px !important;
        font-size: 12.5px !important;
    }}

    .fw-brand-sidebar {{
        position: sticky;
        top: 0;
        z-index: 10;
        background: {sidebar_bg};
        display: flex;
        align-items: center;
        gap: 8px;
        padding: 2px 32px 12px 2px;
        margin-bottom: 10px;
        border-bottom: 1px solid {border};
    }}
    .product-mark {{
        display: inline-flex;
        align-items: center;
        justify-content: center;
        flex-shrink: 0;
        background: #b9f6d4;
        color: #171323;
        border-radius: 10px;
        width: 34px;
        height: 34px;
        font-size: 15px;
        font-weight: 850;
        line-height: 1;
        box-shadow: 0 2px 8px rgba(0, 0, 0, 0.14);
    }}
    .product-mark span {{
        color: {accent};
    }}
    .fw-brand-title {{
        font-size: 14.5px;
        font-weight: 700;
        color: {text};
        letter-spacing: -0.25px;
        line-height: 1.2;
        white-space: nowrap;
    }}
    .fw-brand-sub {{
        font-size: 10.5px;
        color: {text_muted};
        letter-spacing: 0.9px;
        text-transform: uppercase;
        margin-top: 2px;
    }}

    .fw-sidebar-label {{
        font-size: 10.5px;
        font-weight: 700;
        letter-spacing: 1px;
        text-transform: uppercase;
        color: {text_muted};
        margin: 4px 2px 2px;
    }}

    .fw-loaded-card {{
        background: {surface_alt};
        border: 1px solid {border};
        border-left: 3px solid {accent};
        border-radius: 8px;
        padding: 6px 10px;
        margin: 2px 0;
    }}
    .fw-loaded-vendor {{
        display: flex;
        align-items: center;
        gap: 6px;
        font-size: 10.5px;
        font-weight: 700;
        color: {accent_soft};
        text-transform: uppercase;
        letter-spacing: 0.6px;
        line-height: 1.2;
        margin-bottom: 3px;
    }}
    .fw-loaded-vendor img {{
        width: 14px;
        height: 14px;
        object-fit: contain;
        flex-shrink: 0;
    }}
    .fw-loaded-file {{
        font-size: 12.5px;
        font-weight: 600;
        color: {text};
        white-space: nowrap;
        overflow: hidden;
        text-overflow: ellipsis;
        line-height: 1.3;
    }}

    /* ── Main-area Radio widgets ─────────────────────── */
    [data-testid="stRadio"] > label,
    [data-testid="stRadio"] > label p,
    [data-testid="stRadio"] [data-testid="stWidgetLabel"] p {{
        color: {text_muted} !important;
    }}
    [data-testid="stRadio"] [role="radiogroup"] label,
    [data-testid="stRadio"] [role="radiogroup"] label p,
    [data-testid="stRadio"] [role="radiogroup"] label span {{
        color: {text} !important;
    }}

    /* ── Sidebar Vertical Navigation (st.radio) ──────── */
    [data-testid="stSidebar"] [data-testid="stRadio"],
    [data-testid="stSidebar"] [data-testid="stRadio"] > div {{
        width: 100% !important;
    }}
    [data-testid="stSidebar"] [data-testid="stRadio"] [role="radiogroup"] {{
        display: flex !important;
        flex-direction: column !important;
        align-items: stretch !important;
        gap: 2px !important;
        width: 100% !important;
        background: transparent !important;
        border: none !important;
        padding: 0 !important;
    }}
    [data-testid="stSidebar"] [data-testid="stRadio"] [role="radiogroup"] > * {{
        width: 100% !important;
    }}
    [data-testid="stSidebar"] [data-testid="stRadio"] [role="radiogroup"] label {{
        width: 100% !important;
        box-sizing: border-box !important;
        display: flex !important;
        align-items: center !important;
        padding: 5px 10px !important;
        border-radius: 8px !important;
        border: 1px solid transparent !important;
        border-left: 3px solid transparent !important;
        background: transparent !important;
        margin: 0 !important;
        cursor: pointer !important;
        transition: background 0.14s, border-color 0.14s, color 0.14s !important;
    }}
    [data-testid="stSidebar"] [data-testid="stRadio"] [role="radiogroup"] label > div:first-child {{
        display: none !important;
    }}
    [data-testid="stSidebar"] [data-testid="stRadio"] [role="radiogroup"] label p,
    [data-testid="stSidebar"] [data-testid="stRadio"] [role="radiogroup"] label span {{
        color: {text_muted} !important;
        font-size: 13px !important;
        font-weight: 500 !important;
        line-height: 1.3 !important;
    }}
    [data-testid="stSidebar"] [data-testid="stRadio"] [role="radiogroup"] label:hover {{
        background: {hover} !important;
    }}
    [data-testid="stSidebar"] [data-testid="stRadio"] [role="radiogroup"] label:hover p,
    [data-testid="stSidebar"] [data-testid="stRadio"] [role="radiogroup"] label:hover span {{
        color: {text} !important;
    }}
    [data-testid="stSidebar"] [data-testid="stRadio"] [role="radiogroup"] label:has(input:checked) {{
        background: {accent}1a !important;
        border-color: {accent}33 !important;
        border-left: 3px solid {accent} !important;
    }}
    [data-testid="stSidebar"] [data-testid="stRadio"] [role="radiogroup"] label:has(input:checked) p,
    [data-testid="stSidebar"] [data-testid="stRadio"] [role="radiogroup"] label:has(input:checked) span {{
        color: {text} !important;
        font-weight: 600 !important;
    }}

    /* ── Segmented control (lazy_tabs subsections) ───── */
    [data-testid="stButtonGroup"] [data-baseweb="button-group"] {{
        background: transparent !important;
        border-color: {border} !important;
    }}
    [data-testid="stButtonGroup"] button {{
        background: {surface} !important;
        border: 1px solid {border} !important;
        color: {text_muted} !important;
        transition: background 0.14s, color 0.14s, border-color 0.14s !important;
    }}
    [data-testid="stButtonGroup"] button p,
    [data-testid="stButtonGroup"] button span {{
        color: {text_muted} !important;
        font-size: 13px !important;
        font-weight: 500 !important;
    }}
    [data-testid="stButtonGroup"] button:hover {{
        background: {hover} !important;
        border-color: {accent}88 !important;
        color: {text} !important;
    }}
    [data-testid="stButtonGroup"] button:hover p,
    [data-testid="stButtonGroup"] button:hover span {{
        color: {text} !important;
    }}
    [data-testid="stButtonGroup"] button[aria-checked="true"],
    [data-testid="stButtonGroup"] button[data-testid="stBaseButton-segmented_controlActive"],
    [data-testid="stButtonGroup"] button[kind="segmented_controlActive"] {{
        background: {selected} !important;
        border-color: {accent} !important;
        color: {text} !important;
    }}
    [data-testid="stButtonGroup"] button[aria-checked="true"] p,
    [data-testid="stButtonGroup"] button[aria-checked="true"] span,
    [data-testid="stButtonGroup"] button[data-testid="stBaseButton-segmented_controlActive"] p,
    [data-testid="stButtonGroup"] button[data-testid="stBaseButton-segmented_controlActive"] span,
    [data-testid="stButtonGroup"] button[kind="segmented_controlActive"] p,
    [data-testid="stButtonGroup"] button[kind="segmented_controlActive"] span {{
        color: {text} !important;
        font-weight: 600 !important;
    }}

    /* ── Shared theme-aware UI helpers ───────────────── */
    .fw-kv-row {{
        display: flex;
        justify-content: space-between;
        align-items: center;
        gap: 12px;
        padding: 6px 4px;
        border-bottom: 1px solid {border};
        font-size: 13px;
    }}
    .fw-kv-label {{
        color: {text_muted};
    }}
    .fw-kv-val {{
        color: {text};
        font-weight: 600;
        text-align: right;
    }}
    .fw-status-on {{
        color: {success};
        font-weight: 700;
    }}
    .fw-status-off {{
        color: {danger};
        font-weight: 700;
    }}

    .fw-sec-heading {{
        display: flex;
        align-items: baseline;
        gap: 10px;
        margin: 8px 0 6px;
        padding-left: 10px;
        border-left: 3px solid {accent};
    }}
    .fw-sec-title {{
        font-size: 15px;
        font-weight: 700;
        color: {text};
        letter-spacing: -0.2px;
    }}
    .fw-sec-sub {{
        font-size: 12px;
        color: {text_muted};
    }}

    .fw-section-header {{
        display: flex;
        align-items: center;
        gap: 10px;
        font-size: 15px;
        font-weight: 700;
        color: {text};
        padding: 8px 0;
        border-bottom: 1px solid {border};
        margin-bottom: 12px;
    }}
    .fw-section-header .dot {{
        width: 8px;
        height: 8px;
        border-radius: 50%;
        background: {accent};
    }}

    /* ── Cards & status banners ──────────────────────── */
    .fw-card {{
        background: {surface};
        border: 1px solid {border};
        border-radius: 10px;
        padding: 16px 20px;
        margin-bottom: 12px;
        transition: border-color 0.2s, box-shadow 0.2s;
    }}
    .fw-card:hover {{
        border-color: {accent}66;
        box-shadow: 0 0 0 3px {accent}11;
    }}
    .fw-card-title {{
        font-size: 12px;
        font-weight: 600;
        color: {text_muted};
        text-transform: uppercase;
        letter-spacing: 0.5px;
        margin-bottom: 6px;
    }}
    .fw-card-value {{
        font-size: 24px;
        font-weight: 700;
        color: {text};
        line-height: 1.1;
    }}
    .fw-card-sub {{
        font-size: 12px;
        color: {text_muted};
        margin-top: 6px;
    }}

    .fw-status-card {{
        background: {surface};
        border: 1px solid {border};
        border-left-width: 4px;
        border-radius: 10px;
        padding: 12px 16px;
        margin-bottom: 12px;
    }}
    .fw-status-card-allow {{
        border-left-color: {success};
        background: {success}12;
    }}
    .fw-status-card-deny {{
        border-left-color: {danger};
        background: {danger}12;
    }}
    .fw-status-card-warn {{
        border-left-color: {warning};
        background: {warning}12;
    }}
    .fw-status-card-info {{
        border-left-color: {accent};
        background: {accent}10;
    }}
    .fw-status-card-neutral {{
        border-left-color: {border};
        background: {surface_alt};
    }}
    .fw-status-card-title {{
        font-size: 14px;
        font-weight: 700;
        color: {text};
    }}
    .fw-status-card-detail {{
        font-size: 12.5px;
        color: {text_muted};
        margin-top: 3px;
    }}

    /* ── Metric badges ───────────────────────────────── */
    .fw-badge {{
        display: inline-flex;
        align-items: center;
        gap: 5px;
        padding: 2px 9px;
        border-radius: 999px;
        font-size: 11.5px;
        font-weight: 600;
        border: 1px solid;
        white-space: nowrap;
    }}
    .fw-badge-allow   {{ color: {success};     background: {success}18;    border-color: {success}44; }}
    .fw-badge-deny    {{ color: {danger};      background: {danger}18;     border-color: {danger}44; }}
    .fw-badge-warn    {{ color: {warning};     background: {warning}18;    border-color: {warning}44; }}
    .fw-badge-info    {{ color: {accent_soft}; background: {accent}18;     border-color: {accent}44; }}
    .fw-badge-neutral {{ color: {text_muted};  background: {surface_alt};  border-color: {border}; }}

    /* ── Upload area ─────────────────────────────────── */
    [data-testid="stFileUploader"] {{
        background: {surface} !important;
        border: 1px solid {border} !important;
        border-radius: 12px !important;
        padding: 14px !important;
        transition: border-color 0.2s !important;
    }}
    [data-testid="stFileUploader"]:hover {{
        border-color: {accent} !important;
    }}
    [data-testid="stFileUploader"] > label,
    [data-testid="stFileUploader"] label p {{
        color: {text_muted} !important;
        font-size: 13px !important;
    }}
    [data-testid="stFileUploaderDropzone"] {{
        background: {surface_alt} !important;
        border: 1.5px dashed {border} !important;
        border-radius: 10px !important;
        padding: 20px !important;
        color: {text} !important;
    }}
    [data-testid="stFileUploaderDropzone"]:hover {{
        border-color: {accent} !important;
        background: {accent}0d !important;
    }}
    [data-testid="stFileUploaderDropzoneInstructions"],
    [data-testid="stFileUploaderDropzoneInstructions"] div,
    [data-testid="stFileUploaderDropzoneInstructions"] span {{
        color: {text} !important;
    }}
    [data-testid="stFileUploaderDropzoneInstructions"] small {{
        color: {text_muted} !important;
    }}
    [data-testid="stFileUploaderDropzone"] svg {{
        color: {accent_soft} !important;
        fill: {accent_soft} !important;
    }}
    [data-testid="stFileUploaderDropzone"] button,
    [data-testid="stFileUploader"] [data-testid="stBaseButton-secondary"] {{
        background: {accent} !important;
        color: #ffffff !important;
        border: 1px solid {accent} !important;
        border-radius: 8px !important;
        font-size: 13px !important;
        font-weight: 600 !important;
        padding: 7px 15px !important;
    }}
    [data-testid="stFileUploaderDropzone"] button:hover,
    [data-testid="stFileUploader"] [data-testid="stBaseButton-secondary"]:hover {{
        background: {accent_hover} !important;
        border-color: {accent_hover} !important;
    }}

    /* ── Tables ──────────────────────────────────────── */
    [data-testid="stDataFrame"] {{
        border: 1px solid {border} !important;
        border-radius: 10px !important;
        overflow: hidden;
    }}
    .dataframe thead tr th {{
        background: {surface_alt} !important;
        color: {text} !important;
        font-size: 12px !important;
        font-weight: 600 !important;
        text-transform: uppercase !important;
        letter-spacing: 0.4px !important;
        border-bottom: 1px solid {border} !important;
        padding: 8px 12px !important;
    }}
    .dataframe tbody tr td {{
        font-size: 13px !important;
        padding: 7px 12px !important;
        border-bottom: 1px solid {border}88 !important;
        color: {text} !important;
    }}
    .dataframe tbody tr:hover td {{
        background: {accent}0a !important;
    }}
    .dataframe tbody tr:last-child td {{
        border-bottom: none !important;
    }}

    /* ── Inline code & code blocks ───────────────────── */
    [data-testid="stMarkdownContainer"] code,
    [data-testid="stHeadingWithActionElements"] code {{
        background: {code_bg} !important;
        color: {accent_soft} !important;
        border: 1px solid {border} !important;
        border-radius: 6px !important;
        padding: 1px 6px !important;
        font-size: 0.88em !important;
    }}
    [data-testid="stCode"],
    [data-testid="stCode"] pre,
    [data-testid="stMarkdownContainer"] pre {{
        background: {code_bg} !important;
        color: {text} !important;
        border: 1px solid {border} !important;
        border-radius: 8px !important;
    }}
    [data-testid="stCode"] code,
    [data-testid="stCode"] code span,
    [data-testid="stMarkdownContainer"] pre code,
    [data-testid="stMarkdownContainer"] pre code span {{
        background: transparent !important;
        color: {text} !important;
        border: none !important;
        padding: 0 !important;
        opacity: 1 !important;
    }}
    [data-testid="stCode"] .token.deleted,
    [data-testid="stCode"] .token.deleted-sign,
    [data-testid="stCode"] .token.deleted span {{
        color: {diff_del_fg} !important;
    }}
    [data-testid="stCode"] .token.inserted,
    [data-testid="stCode"] .token.inserted-sign,
    [data-testid="stCode"] .token.inserted span {{
        color: {diff_ins_fg} !important;
    }}
    [data-testid="stCode"] .token.coord,
    [data-testid="stCode"] .token.prefix {{
        color: {accent_soft} !important;
    }}
    [data-testid="stCode"] .token.comment {{
        color: {code_comment_fg} !important;
    }}
    [data-testid="stCode"] .token.tag,
    [data-testid="stCode"] .token.keyword {{
        color: {code_tag_fg} !important;
    }}
    [data-testid="stCode"] .token.attr-name {{
        color: {code_attr_fg} !important;
    }}
    [data-testid="stCode"] .token.attr-value,
    [data-testid="stCode"] .token.string {{
        color: {code_str_fg} !important;
    }}

    /* ── Tabs (compact single/secondary level) ───────── */
    [data-testid="stTabs"] [role="tablist"] {{
        gap: 4px;
        border-bottom: 1px solid {border};
        overflow-x: auto !important;
        overflow-y: visible !important;
        flex-wrap: nowrap !important;
        -webkit-overflow-scrolling: touch;
        scrollbar-width: thin;
        padding-bottom: 0;
        padding-right: 1.75rem;
        margin-bottom: 0.5rem;
    }}
    [data-testid="stTabs"] [role="tablist"]::-webkit-scrollbar {{
        height: 3px;
    }}
    [data-testid="stTabs"] [role="tablist"]::-webkit-scrollbar-thumb {{
        background: {border};
        border-radius: 2px;
    }}
    [data-testid="stTabs"] [role="tab"] {{
        background: transparent !important;
        border: 1px solid transparent !important;
        border-bottom: 2px solid transparent !important;
        border-radius: 6px 6px 0 0 !important;
        color: {text_muted} !important;
        font-size: 13px !important;
        padding: 6px 12px !important;
        transition: color 0.15s, background 0.15s !important;
        white-space: nowrap !important;
        flex-shrink: 0 !important;
    }}
    [data-testid="stTabs"] [role="tab"][aria-selected="true"] {{
        background: {surface_alt} !important;
        border-color: {border} {border} transparent !important;
        border-bottom: 2px solid {accent} !important;
        color: {text} !important;
        font-weight: 600 !important;
    }}
    [data-testid="stTabs"] [role="tab"]:hover {{
        color: {text} !important;
        background: {hover} !important;
    }}

    /* ── Expanders (consistent in Light & Dark) ──────── */
    [data-testid="stExpander"] {{
        background: {surface} !important;
        border: 1px solid {border} !important;
        border-radius: 10px !important;
        margin-bottom: 10px !important;
        overflow: hidden;
    }}
    [data-testid="stExpander"] summary {{
        background: {surface_alt} !important;
        color: {text} !important;
        padding: 9px 14px !important;
        font-size: 13.5px !important;
        font-weight: 600 !important;
        border-bottom: 1px solid transparent;
    }}
    [data-testid="stExpander"][open] summary,
    [data-testid="stExpander"] details[open] > summary {{
        border-bottom-color: {border} !important;
    }}
    [data-testid="stExpander"] summary:hover {{
        color: {accent_soft} !important;
        background: {hover} !important;
    }}
    [data-testid="stExpander"] summary svg {{
        color: {text_muted} !important;
        fill: currentColor !important;
    }}

    /* ── Buttons ─────────────────────────────────────── */
    .stButton button, .stDownloadButton button {{
        border: 1px solid {border} !important;
        background: {surface} !important;
        color: {text} !important;
        border-radius: 8px !important;
        font-size: 13px !important;
        font-weight: 600 !important;
        padding: 6px 14px !important;
        min-height: 38px !important;
        transition: all 0.15s !important;
        white-space: nowrap !important;
    }}
    .stButton button[kind="primary"] {{
        background: {accent} !important;
        border-color: {accent} !important;
        color: #ffffff !important;
    }}
    .stButton button:hover, .stDownloadButton button:hover {{
        border-color: {accent} !important;
        background: {surface_alt} !important;
    }}
    .stButton button[kind="primary"]:hover {{
        background: {accent_hover} !important;
        border-color: {accent_hover} !important;
        color: #ffffff !important;
    }}

    /* ── Widget labels, Checkboxes & Toggles ─────────── */
    [data-testid="stWidgetLabel"],
    [data-testid="stWidgetLabel"] p,
    [data-testid="stWidgetLabel"] span,
    [data-testid="stWidgetLabel"] label {{
        color: {text_muted} !important;
        opacity: 1 !important;
    }}
    [data-testid="stCheckbox"] label,
    [data-testid="stCheckbox"] label p,
    [data-testid="stCheckbox"] label span,
    [data-testid="stCheckbox"] [data-testid="stMarkdownContainer"] p,
    [data-testid="stToggle"] label,
    [data-testid="stToggle"] label p,
    [data-testid="stToggle"] label span {{
        color: {text} !important;
        opacity: 1 !important;
    }}

    /* ── Selectbox / Input ───────────────────────────── */
    [data-testid="stSelectbox"], [data-testid="stTextInput"] {{
        border-radius: 8px !important;
    }}
    .stSelectbox > div > div,
    .stTextInput > div > div > input {{
        background: {surface} !important;
        border-color: {border} !important;
        color: {text} !important;
        border-radius: 8px !important;
        font-size: 13px !important;
    }}
    .stTextInput > div > div > input::placeholder {{
        color: {text_muted} !important;
        opacity: 0.85 !important;
    }}
    [data-baseweb="popover"],
    [data-baseweb="popover"] > div,
    [data-testid="stSelectboxVirtualDropdown"],
    [data-baseweb="popover"] [data-baseweb="menu"],
    [data-baseweb="popover"] [role="listbox"] {{
        background-color: {surface} !important;
        background: {surface} !important;
        border-color: {border} !important;
        color: {text} !important;
    }}
    [data-baseweb="popover"] [data-baseweb="menu"],
    [data-baseweb="popover"] [role="listbox"] {{
        border: 1px solid {border} !important;
    }}
    [data-baseweb="popover"] [role="option"],
    [data-testid="stSelectboxVirtualDropdown"] [role="option"] {{
        background-color: {surface} !important;
        color: {text} !important;
    }}
    [data-baseweb="popover"] [role="option"]:hover,
    [data-baseweb="popover"] [aria-selected="true"],
    [data-testid="stSelectboxVirtualDropdown"] [role="option"]:hover,
    [data-testid="stSelectboxVirtualDropdown"] [aria-selected="true"] {{
        background-color: {hover} !important;
        color: {text} !important;
    }}
    [data-baseweb="tooltip"] > div,
    [data-testid="stTooltipContent"] {{
        background-color: {surface_alt} !important;
        color: {text} !important;
        border: 1px solid {border} !important;
    }}

    /* ── Info / warning boxes ────────────────────────── */
    [data-testid="stAlert"],
    [data-testid="stAlert"] > div,
    [data-testid="stAlert"] [data-testid="stAlertContainer"],
    [data-testid="stAlert"] [role="alert"] {{
        background: {surface_alt} !important;
        color: {text} !important;
        border-radius: 10px !important;
        font-size: 13.5px !important;
    }}
    [data-testid="stAlert"] [data-testid="stAlertContainer"],
    [data-testid="stAlert"] [role="alert"] {{
        border: 1px solid {border} !important;
        border-left: 4px solid {info} !important;
        padding: 10px 14px !important;
    }}
    [data-testid="stAlert"]:has([data-testid="stAlertContentWarning"]) [data-testid="stAlertContainer"],
    [data-testid="stAlert"]:has([data-testid="stAlertContentWarning"]) [role="alert"] {{
        border-left-color: {warning} !important;
    }}
    [data-testid="stAlert"]:has([data-testid="stAlertContentError"]) [data-testid="stAlertContainer"],
    [data-testid="stAlert"]:has([data-testid="stAlertContentError"]) [role="alert"] {{
        border-left-color: {danger} !important;
    }}
    [data-testid="stAlert"]:has([data-testid="stAlertContentSuccess"]) [data-testid="stAlertContainer"],
    [data-testid="stAlert"]:has([data-testid="stAlertContentSuccess"]) [role="alert"] {{
        border-left-color: {success} !important;
    }}
    [data-testid="stAlert"] p,
    [data-testid="stAlert"] span,
    [data-testid="stAlert"] div,
    [data-testid="stAlert"] li {{
        color: {text} !important;
        font-weight: 500 !important;
    }}

    /* ── Caption / small text ────────────────────────── */
    [data-testid="stCaptionContainer"],
    [data-testid="stCaptionContainer"] p,
    [data-testid="stCaptionContainer"] span {{
        color: {text_muted} !important;
        opacity: 1 !important;
        font-size: 12px !important;
        margin-bottom: 0 !important;
    }}

    /* ── Progress bar ────────────────────────────────── */
    [data-testid="stProgress"] > div > div {{
        background: linear-gradient(90deg, {accent}, {accent_soft}) !important;
        border-radius: 4px !important;
    }}

    /* ── Status indicator dot ────────────────────────── */
    @keyframes pulse {{
        0% {{ opacity: 1; }}
        50% {{ opacity: 0.4; }}
        100% {{ opacity: 1; }}
    }}
    .status-dot-live {{
        display: inline-block;
        width: 7px;
        height: 7px;
        border-radius: 50%;
        background: {success};
        animation: pulse 2s infinite;
        margin-right: 4px;
    }}

    /* ── Horizontal rule ─────────────────────────────── */
    hr {{ border-color: {border} !important; margin: 0.75rem 0 !important; }}

    /* ── Metrics (single unified style) ──────────────── */
    [data-testid="stMetric"] {{
        background: {surface} !important;
        border: 1px solid {border} !important;
        border-top: 2px solid {accent} !important;
        border-radius: 10px !important;
        padding: 12px 16px !important;
    }}
    [data-testid="stMetricLabel"] {{
        color: {text_muted} !important;
        font-size: 11.5px !important;
        font-weight: 600 !important;
        text-transform: uppercase !important;
        letter-spacing: 0.4px !important;
    }}
    [data-testid="stMetricValue"] {{
        color: {text} !important;
        font-size: 22px !important;
        font-weight: 700 !important;
    }}

    /* ── Scrollbar ───────────────────────────────────── */
    ::-webkit-scrollbar {{ width: 6px; height: 6px; }}
    ::-webkit-scrollbar-track {{ background: {bg}; }}
    ::-webkit-scrollbar-thumb {{ background: {border}; border-radius: 3px; }}
    ::-webkit-scrollbar-thumb:hover {{ background: {text_muted}; }}

    /* ── Landing hero & source cards ─────────────────── */
    .eyebrow {{
        color: {accent_soft};
        font-size: 11px;
        font-weight: 700;
        letter-spacing: 1.4px;
    }}
    .workspace-hero {{
        display: grid;
        grid-template-columns: 1.6fr 1fr;
        align-items: center;
        gap: 20px;
        position: relative;
        overflow: hidden;
        background: linear-gradient(125deg, #201833, #322354 65%, #433071);
        border: 1px solid #7960a4;
        padding: clamp(18px, 2.2vw, 28px);
        border-radius: 16px;
        margin: 4px 0 16px;
    }}
    .workspace-hero h1 {{
        color: #fff;
        font-size: clamp(24px, 3vw, 38px);
        letter-spacing: -1.2px;
        line-height: 1.08;
        margin: 8px 0 10px;
    }}
    .workspace-hero h1 span {{ color: #b9f6d4; }}
    .workspace-hero .eyebrow {{ color: #d6c8ff; }}
    .workspace-hero p {{
        color: #e0d9ee;
        max-width: 540px;
        font-size: 14px;
        line-height: 1.5;
        margin-bottom: 12px;
    }}
    .hero-tags {{ display: flex; flex-wrap: wrap; gap: 8px; margin-top: 8px; }}
    .hero-tags span {{
        border: 1px solid #c4b5fd66;
        border-radius: 6px;
        padding: 4px 9px;
        font-size: 11px;
        color: #eee9ff;
    }}
    .hero-art svg {{ width: 100%; max-height: 175px; display: block; }}
    .art-label {{ color: #d6c8ff; text-align: center; letter-spacing: 2px; font-size: 10px; }}

    .source-card {{
        background: {surface};
        border: 1px solid {border};
        border-top: 3px solid {accent};
        border-radius: 12px;
        padding: 16px 18px;
        min-height: 126px;
        margin-bottom: 10px;
    }}
    .source-card-head {{
        display: flex;
        align-items: center;
        gap: 10px;
        margin-bottom: 8px;
    }}
    .vendor-logo {{
        display: inline-flex;
        align-items: center;
        justify-content: center;
        width: 34px;
        height: 34px;
        flex-shrink: 0;
        padding: 0;
        background: transparent;
        border: none;
        box-sizing: border-box;
    }}
    .vendor-logo img {{
        display: block;
        max-width: 100%;
        max-height: 100%;
        object-fit: contain;
    }}
    .source-mark {{
        display: grid;
        place-items: center;
        flex-shrink: 0;
        background: {accent}22;
        color: {accent_soft};
        border: 1px solid {accent}55;
        border-radius: 9px;
        width: 34px;
        height: 34px;
        font-size: 12.5px;
        font-weight: 750;
    }}
    .source-card h3 {{ font-size: 15.5px; color: {text}; margin: 0; line-height: 1.25; }}
    .source-card p {{ font-size: 12.5px; color: {text_muted}; line-height: 1.45; margin: 0 0 8px; }}
    .source-format {{ font-family: monospace; font-size: 12px; color: {accent_soft}; overflow-wrap: anywhere; }}
    .source-pa {{ border-top-color: #e99b69; }}
    .source-fg {{ border-top-color: #d98cb9; }}
    .source-ts {{ border-top-color: #75cba5; }}
    .source-pa .source-mark {{ color: #e99b69; background: #a75c3222; border-color: #a75c3266; }}
    .source-fg .source-mark {{ color: {accent_soft}; background: {accent}22; }}
    .source-ts .source-mark {{ color: {success}; background: {success}15; border-color: {success}55; }}

    button:focus-visible, input:focus-visible, [role="tab"]:focus-visible {{
        outline: 2px solid {accent_soft} !important;
        outline-offset: 2px;
    }}
    @media(max-width:720px) {{
        .workspace-hero {{ grid-template-columns: 1fr; }}
        .hero-art {{ display: none; }}
    }}
    @media (prefers-reduced-motion: reduce) {{
        *, *::before, *::after {{ animation: none !important; transition: none !important; }}
    }}
    </style>
    """


def inject_css():
    st.markdown(_build_app_css(get_theme_mode()), unsafe_allow_html=True)


def _unload_active_session():
    """Clear active config or TSF session state cleanly."""
    tsf_id = st.session_state.get("tsf_session_id")
    if tsf_id:
        from tsf.extractor import cleanup_session
        from tsf.indexer import drop_index

        cleanup_session(tsf_id)
        drop_index(tsf_id)

    for k in [
        "parsed_data",
        "raw_content",
        "content_hash",
        "filename",
        "vendor",
        "active_section",
        "pa_section",
        "fg_section",
        "tsf_session_id",
        "tsf_filename",
        "tsf_open_dirs",
        "tsf_open_file",
        "tsf_preview",
        "tsf_page",
        "tsf_jump_line",
        "tsf_search_q",
        "tsf_search_mode",
        "tsf_fn_results",
        "tsf_ct_results",
        "tsf_section",
        "tsf_pending_section",
        "tsf_health_mode",
        "tsf_health_result",
        "tsf_health_report_cache",
        "smart_result",
        "smart_root",
        "review_events",
        "review_root",
        "readable_result",
        "readable_root",
        "log_report",
        "sanitizer_result",
        "sanitizer_use_loaded",
        "sanitizer_file_uploader",
        "workspace_mode_select",
        "workspace_mode_radio",
    ]:
        st.session_state.pop(k, None)


WORKSPACE_MODES = [
    "Configuration Reader / TSF",
    "Configuration Comparison",
    "Configuration Sanitizer",
    "Log Analyzer",
]


def render_sidebar(
    vendor: str | None = None,
    section_options: list[str] | None = None,
    section_key: str = "section_nav",
) -> tuple[str, str | None]:
    """Render unified sidebar with sticky brand, adaptive workspace selector, compact file card, and section nav."""
    selected_section: str | None = None
    st.session_state.setdefault("workspace_mode", WORKSPACE_MODES[0])
    if st.session_state["workspace_mode"] not in WORKSPACE_MODES:
        st.session_state["workspace_mode"] = WORKSPACE_MODES[0]
    mode_idx = WORKSPACE_MODES.index(st.session_state["workspace_mode"])

    with st.sidebar:
        st.markdown(
            """
            <div class="fw-brand-sidebar">
                <div class="product-mark">F<span>/</span></div>
                <div>
                    <div class="fw-brand-title">Firewall Config Reader</div>
                    <div class="fw-brand-sub">Analysis Workbench</div>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        st.markdown('<div class="fw-sidebar-label">Workspace</div>', unsafe_allow_html=True)
        if vendor:
            mode = st.selectbox(
                "Workspace",
                WORKSPACE_MODES,
                index=mode_idx,
                key="workspace_mode_select",
                label_visibility="collapsed",
            )
        else:
            mode = st.radio(
                "Workspace",
                WORKSPACE_MODES,
                index=mode_idx,
                key="workspace_mode_radio",
                label_visibility="collapsed",
            )
        st.session_state["workspace_mode"] = mode

        def _render_theme_toggle() -> None:
            current_mode = get_theme_mode()
            toggle_label = (
                "Switch to dark mode"
                if current_mode == "light"
                else "Switch to light mode"
            )
            if st.button(
                toggle_label,
                key="sidebar_theme_toggle",
                width="stretch",
            ):
                set_theme_mode("dark" if current_mode == "light" else "light")
                st.rerun()

        if vendor and mode == "Configuration Reader / TSF":
            is_tsf = vendor == "TSF"
            display_name = (
                st.session_state.get("tsf_filename", "package.zip")
                if is_tsf
                else st.session_state.get("filename", "config")
            )
            btn_label = "New Upload" if is_tsf else "New Config"

            st.markdown(
                f"""
                <div class="fw-loaded-card">
                    <div class="fw-loaded-vendor">{_vendor_sidebar_icon(vendor)}{escape(vendor)}</div>
                    <div class="fw-loaded-file" title="{escape(str(display_name))}">{escape(str(display_name))}</div>
                </div>
                """,
                unsafe_allow_html=True,
            )

            if section_options:
                st.markdown('<div class="fw-sidebar-label">Sections</div>', unsafe_allow_html=True)
                selected_section = st.radio(
                    "Sections",
                    section_options,
                    key=section_key,
                    label_visibility="collapsed",
                )

            with st.container(key="sidebar_footer"):
                if st.button(btn_label, key="sidebar_unload_btn", width="stretch"):
                    _unload_active_session()
                    st.rerun()
                _render_theme_toggle()
        else:
            has_sanitizer_output = (
                mode == "Configuration Sanitizer"
                and bool(st.session_state.get("sanitizer_result"))
            )
            with st.container(key="sidebar_footer"):
                if vendor or has_sanitizer_output:
                    btn_label = "New Upload" if vendor == "TSF" else "New Config"
                    if st.button(btn_label, key="sidebar_unload_btn", width="stretch"):
                        _unload_active_session()
                        st.rerun()
                else:
                    st.caption("Use authorized, sanitized files only.")
                _render_theme_toggle()

    return mode, selected_section


@st.cache_data(show_spinner=False)
def _load_vendor_logo_b64(mark: str) -> str | None:
    import base64

    filename = {"PA": "paloalto_logo.png", "FG": "fortigate_logo.png"}.get(mark)
    if not filename:
        return None
    path = Path(__file__).resolve().parent / "assets" / filename
    try:
        return base64.b64encode(path.read_bytes()).decode("ascii")
    except OSError:
        return None


def _vendor_sidebar_icon(vendor: str) -> str:
    mark = {"Palo Alto": "PA", "FortiGate": "FG"}.get(vendor, "")
    encoded = _load_vendor_logo_b64(mark) if mark else None
    if encoded:
        return f'<img src="data:image/png;base64,{encoded}" alt="{escape(vendor)} logo">'
    return ""


def vendor_card_mark(mark):
    encoded = _load_vendor_logo_b64(mark)
    if encoded:
        alt = "Palo Alto Networks" if mark == "PA" else "FortiGate"
        return f'<div class="vendor-logo"><img src="data:image/png;base64,{encoded}" alt="{alt} logo"></div>'
    return f'<div class="source-mark">{escape(mark)}</div>'


def render_landing():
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
    for col, (mark, name, description, formats) in zip(
        st.columns(3),
        [
            ("PA", "Palo Alto Networks", "Policies, objects, network and device settings", ".xml"),
            ("FG", "FortiGate", "Interfaces, policies, VPN and system settings", ".conf / .txt"),
            ("TS", "Technical support file", "File explorer, health checks and diagnostic evidence", ".zip / .tar / .tgz / .tar.gz"),
        ],
    ):
        with col:
            st.markdown(
                f"""<div class="source-card source-{mark.lower()}"><div class="source-card-head">{vendor_card_mark(mark)}<h3>{name}</h3></div><p>{description}</p><span class="source-format">{formats}</span></div>""",
                unsafe_allow_html=True,
            )
    # NOTE: type= is intentionally omitted. Streamlit's MIME whitelist
    # rejects legitimate ZIP variants (application/x-compressed,
    # application/x-zip-compressed, octet-stream, etc.) that browsers
    # send for .zip files depending on OS. We do our own extension +
    # content validation inside sanitize_upload() / tsf/extractor.py.
    uploaded = st.file_uploader(
        "Drag & drop a config file or TSF archive (.zip / .tar / .tgz / .tar.gz) here, or click to browse",
        help=(
            "Config files: Palo Alto .xml | FortiGate .conf / .txt  (max 50 MB)\n"
            "TSF packages: .zip / .tar / .tgz / .tar.gz  (max 500 MB)"
        ),
        label_visibility="visible",
    )

    if uploaded is None:
        st.caption("Configuration limit: 50 MB · TSF archive limit: 500 MB. Use authorized, sanitized files.")

    return uploaded


# ── Security: sanitize file content ──────────────────────────────────────────
def sanitize_upload(uploaded_file) -> bytes | None:
    """
    Basic security checks on uploaded file:
    - Size limit (50 MB for config files, 500 MB for TSF ZIP archives)
    - Extension whitelist
    - No executable signatures (config files only — ZIP archives are binary
      by nature and are instead validated by tsf/extractor.py)
    """
    MAX_CONFIG_MB = 50
    MAX_TSF_MB = 500
    ALLOWED_CONFIG_EXTS = {".xml", ".conf", ".txt"}
    ALLOWED_TSF_EXTS = {".zip", ".tar", ".tgz", ".tar.gz"}

    name = uploaded_file.name.lower()
    ext = Path(name).suffix
    is_tsf = name.endswith((".zip", ".tar", ".tgz", ".tar.gz"))

    if ext not in ALLOWED_CONFIG_EXTS and not is_tsf:
        st.error(
            f"❌ File type `{ext}` not allowed. "
            f"Use: {', '.join(sorted(ALLOWED_CONFIG_EXTS | ALLOWED_TSF_EXTS))}"
        )
        return None

    content = uploaded_file.read()

    size_limit_mb = MAX_TSF_MB if is_tsf else MAX_CONFIG_MB
    if len(content) > size_limit_mb * 1024 * 1024:
        kind = "TSF archive" if is_tsf else "File"
        st.error(f"❌ {kind} exceeds {size_limit_mb} MB limit.")
        return None

    if not is_tsf:
        FORBIDDEN_SIGS = [
            b"<script",  # XSS in XML
            b"<?php",  # PHP injection
            b"#!/",  # Shell scripts
            b"\x4d\x5a",  # PE executable (MZ)
            b"\x7fELF",  # ELF executable
        ]

        content_lower = content[:512].lower()
        for sig in FORBIDDEN_SIGS:
            if sig in content_lower:
                st.error("❌ File content failed security check.")
                return None

    return content


@st.cache_resource(show_spinner=False, max_entries=8)
def _get_pa_parsers(content_hash: str, _content: bytes) -> dict[str, CachedParser]:
    """Parse Palo Alto XML once per file hash and wrap section parsers with memoization."""
    import xml.etree.ElementTree as ET
    from parsers.palo_dashboard import PaloDashboardParser
    from parsers.palo_policies import PaloPoliciesParser
    from parsers.palo_objects import PaloObjectsParser
    from parsers.palo_network import PaloNetworkParser
    from parsers.palo_device import PaloDeviceParser

    root = ET.fromstring(_content.lstrip(b"\xef\xbb\xbf"))
    return {
        "Dashboard": CachedParser(PaloDashboardParser(root)),
        "Policies": CachedParser(PaloPoliciesParser(root)),
        "Objects": CachedParser(PaloObjectsParser(root)),
        "Network": CachedParser(PaloNetworkParser(root)),
        "Device": CachedParser(PaloDeviceParser(root)),
    }


@st.cache_resource(show_spinner=False, max_entries=8)
def _get_fg_parser(content_hash: str, _content: bytes) -> CachedParser:
    """Decode and wrap FortiGateParser once per file hash."""
    from parsers.fortigate import FortiGateParser

    text = _content.decode("utf-8", errors="replace")
    return CachedParser(FortiGateParser(text))


# ── Main app ──────────────────────────────────────────────────────────────────
def main():
    if not require_auth():
        return

    inject_css()

    has_config = "parsed_data" in st.session_state
    has_tsf = "tsf_session_id" in st.session_state
    vendor = st.session_state.get("vendor") if (has_config or has_tsf) else None

    section_options: list[str] | None = None
    section_key = "active_section"
    if has_tsf:
        pending_tsf_sec = st.session_state.pop("tsf_pending_section", None)
        if pending_tsf_sec in TSF_SECTIONS:
            st.session_state["tsf_section"] = pending_tsf_sec
        elif st.session_state.get("tsf_section") not in TSF_SECTIONS:
            st.session_state["tsf_section"] = TSF_SECTIONS[0]
        section_options = TSF_SECTIONS
        section_key = "tsf_section"
    elif has_config:
        section_options = UNIFIED_SECTIONS

    mode, selected_section = render_sidebar(
        vendor=vendor,
        section_options=section_options,
        section_key=section_key,
    )

    if mode == "Log Analyzer":
        from views.readable_logs import render

        render()
        return

    if mode == "Configuration Comparison":
        from views.config_compare import render_comparison

        render_comparison(sanitize_upload)
        return

    if mode == "Configuration Sanitizer":
        from views.sanitizer_view import render_sanitizer

        render_sanitizer(sanitize_upload)
        return

    if not has_config and not has_tsf:
        uploaded = render_landing()

        if uploaded:
            content = sanitize_upload(uploaded)
            if content:
                name_lower = uploaded.name.lower()

                if name_lower.endswith((".zip", ".tar", ".tgz", ".tar.gz")):
                    _handle_tsf_upload(content, uploaded.name)
                else:
                    content_hash = hashlib.sha256(content).hexdigest()
                    vendor_name = (
                        "Palo Alto" if name_lower.endswith(".xml") else "FortiGate"
                    )
                    try:
                        with st.spinner(f"Parsing `{uploaded.name}`…"):
                            if vendor_name == "Palo Alto":
                                _get_pa_parsers(content_hash, content)
                            else:
                                _get_fg_parser(content_hash, content)
                    except Exception as e:
                        st.error(f"❌ Error parsing config: {e}")
                        import traceback

                        with st.expander("🔍 Error details"):
                            st.code(traceback.format_exc())
                        return

                    st.session_state.raw_content = content
                    st.session_state.content_hash = content_hash
                    st.session_state.filename = uploaded.name
                    st.session_state.vendor = vendor_name
                    st.session_state.parsed_data = True
                    st.rerun()
        return

    if has_tsf:
        _render_tsf_session(selected_section)
        return

    # ── Config viewer flow (sidebar-driven section routing) ─────────────────
    try:
        content = st.session_state.raw_content
        content_hash = st.session_state.get("content_hash")
        if not content_hash:
            content_hash = hashlib.sha256(content).hexdigest()
            st.session_state.content_hash = content_hash

        section = selected_section or UNIFIED_SECTIONS[0]

        if vendor == "Palo Alto":
            parsers = _get_pa_parsers(content_hash, content)

            if section == "Overview":
                from views.overview_view import render_pa_overview
                render_pa_overview(
                    parsers["Dashboard"],
                    device_parser=parsers["Device"],
                    network_parser=parsers["Network"],
                    policies_parser=parsers["Policies"],
                    objects_parser=parsers["Objects"],
                )
            elif section == "Interfaces":
                from views.palo_network_views import render_pa_interfaces_section
                render_pa_interfaces_section(parsers["Network"])
            elif section == "Network":
                from views.palo_network_views import render_pa_network_unified
                render_pa_network_unified(parsers["Network"])
            elif section == "Policies":
                from views.palo_policies_views import render_pa_policies
                render_pa_policies(parsers["Policies"])
            elif section == "Objects & Security":
                from views.palo_objects_views import render_pa_objects
                render_pa_objects(parsers["Objects"])
            elif section == "VPN & Remote Access":
                from views.palo_network_views import render_pa_vpn_section
                render_pa_vpn_section(parsers["Network"])
            elif section == "Users & Auth":
                from views.palo_device_views import render_pa_users_auth
                render_pa_users_auth(parsers["Device"])
            elif section == "System & Logging":
                from views.palo_device_views import render_pa_system_logging
                render_pa_system_logging(parsers["Device"])

        else:  # FortiGate
            fg = _get_fg_parser(content_hash, content)

            if section == "Overview":
                from views.overview_view import render_fg_overview
                render_fg_overview(fg)
            elif section == "Interfaces":
                from views.interface_view import render_interfaces
                render_interfaces(fg.parse_interfaces(), "FortiGate")
            elif section == "Network":
                from views.network_view import render_fg_network_unified
                render_fg_network_unified(fg)
            elif section == "Policies":
                from views.policy_objects_view import render_fg_policies
                render_fg_policies(fg)
            elif section == "Objects & Security":
                from views.policy_objects_view import render_fg_objects_security
                render_fg_objects_security(fg)
            elif section == "VPN & Remote Access":
                from views.vpn_view import render_vpn
                render_vpn(fg)
            elif section == "Users & Auth":
                from views.user_view import render_user_auth
                render_user_auth(fg)
            elif section == "System & Logging":
                from views.system_view import render_fg_system_logging
                render_fg_system_logging(fg)

    except Exception as e:
        st.error(f"❌ Error loading config: {e}")
        import traceback

        with st.expander("🔍 Error details"):
            st.code(traceback.format_exc())


# ── TSF upload / extraction / routing ─────────────────────────────────────────
def _handle_tsf_upload(zip_bytes: bytes, filename: str):
    """Validate + extract a TSF archive, build index, and open TSF Explorer."""
    from tsf.extractor import cleanup_old_sessions, validate_and_extract
    from tsf.indexer import build_file_index, start_content_indexing

    st.info("📦 TSF package detected. Preparing analysis environment…")

    progress_bar = st.progress(0, text="Starting extraction…")

    def _on_progress(frac: float, msg: str):
        progress_bar.progress(min(1.0, max(0.0, frac)), text=f"⚙️ {msg}")

    cleanup_old_sessions(max_age_hours=6)

    result = validate_and_extract(zip_bytes, progress_cb=_on_progress, filename=filename)
    progress_bar.empty()

    if not result.success:
        st.error(f"❌ TSF extraction failed: {result.error}")
        return

    if result.skipped:
        with st.expander(f"⚠️ {len(result.skipped)} item(s) skipped during extraction"):
            st.code("\n".join(result.skipped[:200]))
            if len(result.skipped) > 200:
                st.caption(f"…and {len(result.skipped) - 200} more.")

    with st.spinner("Indexing directory structure…"):
        build_file_index(result.session_id, result.session_path)

    start_content_indexing(result.session_id)

    st.session_state.tsf_session_id = result.session_id
    st.session_state.tsf_filename = filename
    st.session_state.vendor = "TSF"
    st.session_state.filename = "TSF Package"

    st.success(f"✅ Extracted {result.total_files:,} files. Opening TSF Explorer…")
    st.rerun()


def _render_tsf_session(selected_section: str | None = None):
    """Render the TSF Explorer page once a TSF session is active."""
    from tsf.extractor import get_session_path
    from tsf.indexer import get_index
    from views.tsf_explorer import render_tsf_explorer

    session_id = st.session_state.tsf_session_id
    session_path = get_session_path(session_id)
    if session_path is None:
        st.error(
            "❌ This TSF session has expired or was cleaned up. "
            "Please upload the package again."
        )
        return

    index_state = get_index(session_id)
    if index_state is None:
        st.error(
            "❌ Index not found for this session. Please upload the package again."
        )
        return

    try:
        render_tsf_explorer(
            index_state, selected_section=selected_section or TSF_SECTIONS[0]
        )
    except Exception as e:
        st.error(f"❌ Error rendering TSF Explorer: {e}")
        import traceback

        with st.expander("🔍 Error details"):
            st.code(traceback.format_exc())


if __name__ == "__main__":
    main()
