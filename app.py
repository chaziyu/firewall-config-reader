"""
app.py  –  Firewall Config Reader
Enterprise-grade, cybersecurity-themed, dark-mode UI
"""

import os
import time
import base64
import hashlib
from html import escape
from pathlib import Path

import streamlit as st

# TSF (Technical Support File) modules
from tsf.extractor import validate_and_extract, cleanup_old_sessions
from tsf.indexer import build_file_index, start_content_indexing, get_index

# ── Page config must be FIRST ────────────────────────────────────────────────
st.set_page_config(
    page_title="Firewall Config Reader",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="collapsed",
)

# ── Security: basic session auth ─────────────────────────────────────────────
_VALID_TOKENS = {}


def _hash(pw: str) -> str:
    return hashlib.sha256(pw.encode()).hexdigest()


def require_auth():
    """Simple password gate — set FW_PASSWORD env var to enable."""
    pw_required = os.environ.get("FW_PASSWORD", "")
    if not pw_required:
        return True  # No password set → open access (localhost dev)

    if st.session_state.get("authenticated"):
        return True

    st.markdown(
        """
    <div style="max-width:380px;margin:80px auto;background:#191921;
                border:1px solid #393747;border-radius:14px;padding:36px">
        <div style="text-align:center;margin-bottom:24px">
            <span style="font-size:40px">🔒</span>
            <h2 style="color:#f5f3ff;margin:8px 0 4px">Firewall Config Reader</h2>
            <p style="color:#b3afc4;font-size:13px">Authentication required</p>
        </div>
    </div>
    """,
        unsafe_allow_html=True,
    )

    pw = st.text_input(
        "Password", type="password", key="auth_pw", placeholder="Enter access password"
    )
    if st.button("Sign In", use_container_width=True):
        if _hash(pw) == _hash(pw_required):
            st.session_state.authenticated = True
            st.rerun()
        else:
            st.error("❌ Incorrect password.")
            time.sleep(1)  # Brute-force delay
    return False


# ── CSS injection ─────────────────────────────────────────────────────────────
def inject_css():
    theme = st.session_state.get("theme", "dark")
    if theme == "dark":
        bg = "#101015"
        bg2 = "#191921"
        bg3 = "#242430"
        border = "#393747"
        text = "#f5f3ff"
        text2 = "#b3afc4"
        accent = "#7551d6"
        accent2 = "#c4b5fd"
        success = "#3fb950"
        warning = "#d29922"
        danger = "#f85149"
        card_bg = "#191921"
    else:
        bg = "#f5f3fa"
        bg2 = "#ffffff"
        bg3 = "#eeeaf6"
        border = "#d8d1e6"
        text = "#201b30"
        text2 = "#625b73"
        accent = "#6840bd"
        accent2 = "#5632a0"
        success = "#1a7f37"
        warning = "#9a6700"
        danger = "#cf222e"
        card_bg = "#ffffff"

    st.markdown(
        f"""
    <style>
    /* ── Root reset ──────────────────────────────────── */
    html, body, [class*="css"] {{
        font-family: 'Inter', 'Segoe UI', system-ui, sans-serif !important;
    }}
    .stApp {{
        background: {bg} !important;
        color: {text} !important;
    }}

    /* ── Hide default streamlit chrome ─────────────── */
    #MainMenu, footer, header {{ visibility: hidden; }}
    .block-container {{ padding-top: 1rem !important; max-width: 100% !important; }}

    /* ── Custom topbar ──────────────────────────────── */
    .fw-topbar {{
        display: flex;
        align-items: center;
        justify-content: space-between;
        background: {bg2};
        border-bottom: 1px solid {border};
        padding: 12px 24px;
        position: sticky;
        top: 0;
        z-index: 1000;
        margin: -1rem -1rem 1.5rem -1rem;
    }}
    .fw-topbar-brand {{
        display: flex;
        align-items: center;
        gap: 10px;
        font-size: 17px;
        font-weight: 700;
        color: {text};
        letter-spacing: -0.3px;
    }}
    .fw-topbar-brand span {{ color: {accent2}; }}
    .fw-topbar-right {{
        display: flex;
        align-items: center;
        gap: 16px;
    }}

    /* ── Theme toggle pill ──────────────────────────── */
    .theme-toggle-wrapper {{
        display: flex;
        align-items: center;
        gap: 8px;
        font-size: 13px;
        color: {text2};
    }}
    .toggle-pill {{
        position: relative;
        width: 42px;
        height: 22px;
        background: {"#7551d6" if theme == "dark" else border};
        border-radius: 11px;
        cursor: pointer;
        transition: background 0.25s;
        display: inline-block;
        vertical-align: middle;
        border: none;
    }}
    .toggle-pill::after {{
        content: "";
        position: absolute;
        top: 2px;
        left: {"20px" if theme == "dark" else "2px"};
        width: 18px;
        height: 18px;
        background: white;
        border-radius: 50%;
        transition: left 0.25s;
        box-shadow: 0 1px 3px rgba(0,0,0,0.3);
    }}

    /* ── Sidebar ────────────────────────────────────── */
    [data-testid="stSidebar"] {{
        background: {bg2} !important;
        border-right: 1px solid {border} !important;
        min-width: 220px !important;
    }}
    [data-testid="stSidebar"] .block-container {{
        padding: 1.5rem 1rem !important;
    }}
    .sidebar-logo {{
        text-align: center;
        padding: 0 0 20px 0;
        border-bottom: 1px solid {border};
        margin-bottom: 20px;
    }}
    .sidebar-logo h2 {{
        font-size: 16px;
        font-weight: 700;
        color: {accent2};
        margin: 10px 0 4px;
        letter-spacing: -0.3px;
    }}
    .sidebar-logo p {{
        font-size: 11px;
        color: {text2};
        margin: 0;
    }}
    .nav-item {{
        display: flex;
        align-items: center;
        gap: 10px;
        padding: 9px 12px;
        border-radius: 8px;
        font-size: 13.5px;
        color: {text2};
        cursor: pointer;
        transition: all 0.15s;
        margin-bottom: 2px;
        border: 1px solid transparent;
    }}
    .nav-item:hover {{
        background: {bg3};
        color: {text};
        border-color: {border};
    }}
    .nav-item.active {{
        background: {accent}22;
        color: {accent2};
        border-color: {accent}44;
        font-weight: 600;
    }}

    /* ── Cards ──────────────────────────────────────── */
    .fw-card {{
        background: {card_bg};
        border: 1px solid {border};
        border-radius: 12px;
        padding: 20px 24px;
        margin-bottom: 16px;
        transition: border-color 0.2s, box-shadow 0.2s;
    }}
    .fw-card:hover {{
        border-color: {accent}66;
        box-shadow: 0 0 0 3px {accent}11;
    }}
    .fw-card-title {{
        font-size: 13px;
        font-weight: 600;
        color: {text2};
        text-transform: uppercase;
        letter-spacing: 0.5px;
        margin-bottom: 8px;
    }}
    .fw-card-value {{
        font-size: 28px;
        font-weight: 700;
        color: {text};
        line-height: 1;
    }}
    .fw-card-sub {{
        font-size: 12px;
        color: {text2};
        margin-top: 6px;
    }}

    /* ── Metric badge ───────────────────────────────── */
    .fw-badge {{
        display: inline-flex;
        align-items: center;
        gap: 5px;
        padding: 3px 10px;
        border-radius: 20px;
        font-size: 12px;
        font-weight: 600;
        border: 1px solid;
    }}
    .fw-badge-allow  {{ color:{success};  background:{success}18;  border-color:{success}44; }}
    .fw-badge-deny   {{ color:{danger};   background:{danger}18;   border-color:{danger}44;  }}
    .fw-badge-info   {{ color:{accent2};  background:{accent}18;   border-color:{accent}44;  }}
    .fw-badge-warn   {{ color:{warning};  background:{warning}18;  border-color:{warning}44; }}

    /* ── Section headers ────────────────────────────── */
    .fw-section-header {{
        display: flex;
        align-items: center;
        gap: 10px;
        font-size: 15px;
        font-weight: 700;
        color: {text};
        padding: 10px 0 10px;
        border-bottom: 1px solid {border};
        margin-bottom: 16px;
        letter-spacing: -0.2px;
    }}
    .fw-section-header .dot {{
        width: 8px;
        height: 8px;
        border-radius: 50%;
        background: {accent};
    }}

    /* ── Upload area ────────────────────────────────── */
    [data-testid="stFileUploader"] {{
        background: {bg2} !important;
        border: 2px dashed {border} !important;
        border-radius: 14px !important;
        padding: 24px !important;
        transition: border-color 0.2s !important;
    }}
    [data-testid="stFileUploader"]:hover {{
        border-color: {accent} !important;
        background: {accent}08 !important;
    }}
    [data-testid="stFileUploader"] label {{
        color: {text2} !important;
        font-size: 14px !important;
    }}

    /* ── Tables ─────────────────────────────────────── */
    [data-testid="stDataFrame"] {{
        border: 1px solid {border} !important;
        border-radius: 10px !important;
        overflow: hidden;
    }}
    .dataframe thead tr th {{
        background: {bg3} !important;
        color: {text2} !important;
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
        border-bottom: 1px solid {border}66 !important;
        color: {text} !important;
    }}
    .dataframe tbody tr:hover td {{
        background: {accent}0a !important;
    }}
    .dataframe tbody tr:last-child td {{
        border-bottom: none !important;
    }}

    /* ── Tabs ───────────────────────────────────────── */
    [data-testid="stTabs"] [role="tablist"] {{
        gap: 4px;
        border-bottom: 1px solid {border};
        overflow-x: auto !important;
        overflow-y: visible !important;
        flex-wrap: nowrap !important;
        -webkit-overflow-scrolling: touch;
        scrollbar-width: thin;
        padding-bottom: 2px;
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
        border-radius: 8px 8px 0 0 !important;
        color: {text2} !important;
        font-size: 13px !important;
        padding: 7px 14px !important;
        transition: all 0.15s !important;
        white-space: nowrap !important;
        flex-shrink: 0 !important;
    }}
    [data-testid="stTabs"] [role="tab"][aria-selected="true"] {{
        background: {bg3} !important;
        border-color: {border} {border} {bg3} !important;
        color: {accent2} !important;
        font-weight: 600 !important;
    }}
    [data-testid="stTabs"] [role="tab"]:hover {{
        color: {text} !important;
        background: {bg3}88 !important;
    }}

    /* ── Expanders ──────────────────────────────────── */
    [data-testid="stExpander"] {{
        background: {bg2} !important;
        border: 1px solid {border} !important;
        border-radius: 10px !important;
        margin-bottom: 8px !important;
    }}
    [data-testid="stExpander"] summary {{
        padding: 10px 16px !important;
        color: {text} !important;
        font-size: 14px !important;
        font-weight: 500 !important;
    }}
    [data-testid="stExpander"] summary:hover {{
        color: {accent2} !important;
    }}

    /* ── Buttons ────────────────────────────────────── */
    .stButton button {{
        background: {accent} !important;
        color: white !important;
        border: none !important;
        border-radius: 8px !important;
        font-size: 13px !important;
        font-weight: 600 !important;
        padding: 8px 18px !important;
        transition: all 0.15s !important;
        letter-spacing: 0.2px !important;
        white-space: nowrap !important;
        min-width: fit-content !important;
        width: auto !important;
        overflow: visible !important;
    }}
    .stButton button:hover {{
        background: {accent2} !important;
        transform: translateY(-1px);
        box-shadow: 0 4px 12px {accent}44 !important;
    }}

    /* ── Selectbox / Input ──────────────────────────── */
    [data-testid="stSelectbox"], [data-testid="stTextInput"] {{
        border-radius: 8px !important;
    }}
    .stSelectbox > div > div,
    .stTextInput > div > div > input {{
        background: {bg3} !important;
        border-color: {border} !important;
        color: {text} !important;
        border-radius: 8px !important;
        font-size: 13px !important;
    }}

    /* ── Info / warning boxes ───────────────────────── */
    [data-testid="stAlert"] {{
        border-radius: 10px !important;
        border-left-width: 4px !important;
        font-size: 13px !important;
    }}

    /* ── Caption / small text ───────────────────────── */
    [data-testid="stCaptionContainer"] {{
        color: {text2} !important;
        font-size: 12px !important;
    }}

    /* ── Progress bar ───────────────────────────────── */
    [data-testid="stProgress"] > div > div {{
        background: linear-gradient(90deg, {accent}, {accent2}) !important;
        border-radius: 4px !important;
    }}

    /* ── Vendor card landing ─────────────────────────── */
    .vendor-card {{
        background: {bg2};
        border: 1px solid {border};
        border-radius: 16px;
        padding: 32px 24px;
        text-align: center;
        cursor: pointer;
        transition: all 0.2s;
        min-height: 200px;
        display: flex;
        flex-direction: column;
        align-items: center;
        justify-content: center;
        gap: 12px;
    }}
    .vendor-card:hover {{
        border-color: {accent};
        box-shadow: 0 0 0 3px {accent}22, 0 8px 24px rgba(0,0,0,0.3);
        transform: translateY(-2px);
    }}
    .vendor-card h3 {{
        font-size: 17px;
        font-weight: 700;
        color: {text};
        margin: 0;
    }}
    .vendor-card p {{
        font-size: 12px;
        color: {text2};
        margin: 0;
    }}

    /* ── Upload drop zone extra styling ─────────────── */
    .upload-zone {{
        background: {bg2};
        border: 2px dashed {border};
        border-radius: 16px;
        padding: 40px 32px;
        text-align: center;
        transition: all 0.2s;
        margin: 20px 0;
    }}
    .upload-zone:hover {{
        border-color: {accent};
        background: {accent}08;
    }}
    .upload-icon {{
        font-size: 40px;
        margin-bottom: 12px;
    }}
    .upload-title {{
        font-size: 16px;
        font-weight: 600;
        color: {text};
        margin-bottom: 6px;
    }}
    .upload-sub {{
        font-size: 13px;
        color: {text2};
    }}

    /* ── Status indicator dots ───────────────────────── */
    @keyframes pulse {{
        0% {{ opacity: 1; }}
        50% {{ opacity: 0.4; }}
        100% {{ opacity: 1; }}
    }}
    .status-dot-live {{
        display: inline-block;
        width: 8px; height: 8px;
        border-radius: 50%;
        background: {success};
        animation: pulse 2s infinite;
        margin-right: 6px;
    }}

    /* ── Horizontal rule ────────────────────────────── */
    hr {{ border-color: {border} !important; }}

    /* ── Metric override ────────────────────────────── */
    [data-testid="stMetric"] {{
        background: {bg2} !important;
        border: 1px solid {border} !important;
        border-radius: 10px !important;
        padding: 14px 18px !important;
    }}
    [data-testid="stMetricLabel"] {{
        color: {text2} !important;
        font-size: 12px !important;
        font-weight: 600 !important;
        text-transform: uppercase !important;
        letter-spacing: 0.4px !important;
    }}
    [data-testid="stMetricValue"] {{
        color: {text} !important;
        font-size: 24px !important;
        font-weight: 700 !important;
    }}

    /* ── Scrollbar ──────────────────────────────────── */
    ::-webkit-scrollbar {{ width: 6px; height: 6px; }}
    ::-webkit-scrollbar-track {{ background: {bg}; }}
    ::-webkit-scrollbar-thumb {{ background: {border}; border-radius: 3px; }}
    ::-webkit-scrollbar-thumb:hover {{ background: {text2}; }}

    /* Workbench design system */
    .block-container {{ padding: 2rem clamp(1rem, 3vw, 3rem) 3rem !important; max-width: 1600px !important; }}
    header {{ visibility: visible !important; background: transparent !important; }}
    .product-header {{ display:flex; align-items:center; gap:12px; padding: 8px 0 20px; border-bottom:1px solid {border}; }}
    .product-mark,.source-mark {{ display:grid; place-items:center; background:{accent}22; color:{accent2}; border:1px solid {accent}55; border-radius:12px; width:42px; height:42px; font-weight:750; }}
    .product-header strong {{ font-size:19px; letter-spacing:-.5px; }}
    .product-header small {{ display:block; color:{text2}; font-size:10px; letter-spacing:1.5px; margin-top:3px; }}
    .workspace-hero {{ background:linear-gradient(115deg,{bg2},{accent}12); border:1px solid {border}; border-radius:18px; padding:clamp(22px,4vw,48px); margin:12px 0 22px; }}
    .workspace-hero h1 {{ color:{text}; font-size:clamp(27px,4vw,44px); letter-spacing:-1.4px; line-height:1.15; margin:12px 0; }}
    .workspace-hero p,.source-card p {{ color:{text2}; line-height:1.6; }}
    .eyebrow {{ color:{accent2}; font-size:11px; font-weight:700; letter-spacing:1.5px; }}
    .source-card {{ background:{bg2}; border:1px solid {border}; border-radius:14px; padding:20px; min-height:205px; }}
    .source-card h3 {{ font-size:17px; color:{text}; margin:12px 0 4px; }}
    .source-card p {{ font-size:13px; margin:0 0 12px; }}
    .source-format {{ font-family:monospace; font-size:12px; color:{accent2}; overflow-wrap:anywhere; }}
    .stButton button,.stDownloadButton button {{ border:1px solid {border} !important; background:{bg2} !important; color:{text} !important; min-height:40px; white-space:normal !important; }}
    .stButton button[kind="primary"] {{ background:{accent} !important; color:white !important; }}
    .stButton button:hover,.stDownloadButton button:hover {{ border-color:{accent} !important; transform:none; box-shadow:none !important; }}
    button:focus-visible, input:focus-visible, [role="tab"]:focus-visible {{ outline:2px solid {accent2} !important; outline-offset:3px; }}
    [data-testid="stRadio"] [role="radiogroup"] {{ gap:12px; flex-wrap:wrap; }}
    [data-testid="stRadio"] [role="radiogroup"] label {{ padding:8px 12px; border:1px solid {border}; border-radius:9px; background:{bg2}; }}
    [data-testid="stRadio"] [role="radiogroup"] label:has(input:checked) {{ border-color:{accent}; background:{accent}16; }}
    [data-testid="stFileUploader"] {{ padding:16px !important; border:1px solid {border} !important; }}
    [data-testid="stFileUploaderDropzone"] {{ background:{bg3} !important; border:1px dashed {border}; border-radius:10px; }}
    [data-testid="stMetric"] {{ padding:18px !important; border-radius:14px !important; }}

    /* Contrast-led visual identity */
    .stApp {{ background: radial-gradient(ellipse at 95% 0%, {accent}12, transparent 36%), {bg} !important; }}
    .product-header {{ padding: 12px 0 22px; gap:14px; }}
    .product-mark {{ background:#b9f6d4; color:#171323; border:0; width:48px; height:48px; font-size:24px; font-weight:850; box-shadow:0 4px 18px #0002; }}
    .product-mark span,.brand-accent {{ color:#7551d6; }}
    .edition-label {{ margin-left:auto; font-size:10px; font-weight:700; letter-spacing:1.8px; color:{text2}; }}
    .workspace-hero {{ display:grid; grid-template-columns:1.55fr 1fr; align-items:center; gap:24px; position:relative; overflow:hidden; background:linear-gradient(125deg,#201833,#322354 65%,#433071); border:1px solid #7960a4; padding:clamp(24px,4vw,54px); border-radius:24px; }}
    .workspace-hero h1 {{ color:#fff; font-size:clamp(32px,4.5vw,62px); letter-spacing:-2px; line-height:1.04; margin:18px 0; }}
    .workspace-hero h1 span {{ color:#b9f6d4; }}
    .workspace-hero .eyebrow {{ color:#d6c8ff; }}
    .workspace-hero p {{ color:#e0d9ee; max-width:540px; font-size:15px; }}
    .hero-tags {{ display:flex; flex-wrap:wrap; gap:8px; margin-top:24px; }}
    .hero-tags span {{ border:1px solid #c4b5fd66; border-radius:6px; padding:6px 10px; font-size:11px; color:#eee9ff; }}
    .hero-art svg {{ width:100%; max-height:260px; display:block; }}
    .art-label {{ color:#d6c8ff; text-align:center; letter-spacing:2px; font-size:10px; }}
    .source-card {{ border-top:3px solid {accent}; padding:22px; min-height:215px; box-shadow:0 8px 24px #0000000d; }}
    .source-pa {{ border-top-color:#e99b69; }} .source-fg {{ border-top-color:#d98cb9; }} .source-ts {{ border-top-color:#75cba5; }}
    .vendor-logo {{ display:flex; align-items:center; justify-content:center; width:100%; max-width:190px; height:56px; padding:8px 12px; background:#ffffff; border:1px solid #e4e1eb; border-radius:9px; box-sizing:border-box; }}
    .vendor-logo img {{ display:block; max-width:100%; max-height:100%; object-fit:contain; }}
    .source-pa .source-mark {{ color:#f6bd98; background:#a75c3222; border-color:#a75c3266; }}
    .source-fg .source-mark {{ color:{accent2}; background:{accent}22; }}
    .source-ts .source-mark {{ color:{success}; background:{success}15; border-color:{success}55; }}
    [data-testid="stRadio"] [role="radiogroup"] label:has(input:checked) {{ background:{accent} !important; border-color:{accent} !important; }}
    [data-testid="stRadio"] [role="radiogroup"] label:has(input:checked) p {{ color:white !important; }}
    [data-testid="stMetric"] {{ border-top:2px solid {accent} !important; }}
    [data-testid="stTabs"] [role="tab"][aria-selected="true"] {{ border-bottom:2px solid {accent2} !important; }}
    [data-testid="stFileUploaderDropzone"] {{ padding:24px !important; }}
    @media(max-width:720px) {{ .workspace-hero {{ grid-template-columns:1fr; }} .hero-art {{ display:none; }} .edition-label {{ display:none; }} }}
    @media (prefers-reduced-motion: reduce) {{ *, *::before, *::after {{ animation:none !important; transition:none !important; }} }}
    </style>
    """,
        unsafe_allow_html=True,
    )


# ── Topbar with theme toggle ──────────────────────────────────────────────────
def render_topbar():
    st.markdown("""
    <div class="product-header"><div class="product-mark">F<span> / </span></div>
    <div><strong>Firewall<span class="brand-accent"> / </span>Config Reader</strong><small>NETWORK INTELLIGENCE WORKBENCH</small></div><div class="edition-label">ANALYSIS SUITE</div></div>
    """, unsafe_allow_html=True)


def render_sidebar(vendor: str | None):
    with st.sidebar:
        st.caption("WORKSPACE STATUS")
        if vendor:
            st.success("TSF archive loaded" if vendor == "TSF" else f"{vendor} configuration loaded")
        else:
            st.caption("Choose a workspace above to begin.")
        st.divider()
        st.caption("DISPLAY")
        theme = st.session_state.get("theme", "dark")
        if st.button("Switch to light mode" if theme == "dark" else "Switch to dark mode", key="theme_toggle", use_container_width=True):
            st.session_state.theme = "light" if theme == "dark" else "dark"
            st.rerun()
        st.divider()
        st.caption("DATA HANDLING")
        st.caption("Use authorized, sanitized files. TSF archives may be extracted to temporary storage.")
        st.caption("Local edition processes files on your computer; hosted edition processes files on the server.")


def vendor_card_mark(mark):
    filename = {"PA": "paloalto_logo.png", "FG": "fortigate_logo.png"}.get(mark)
    if filename:
        path = Path(__file__).resolve().parent / "assets" / filename
        try:
            encoded = base64.b64encode(path.read_bytes()).decode("ascii")
            alt = "Palo Alto Networks" if mark == "PA" else "FortiGate"
            return f'<div class="vendor-logo"><img src="data:image/png;base64,{encoded}" alt="{alt} logo"></div>'
        except OSError:
            pass
    return f'<div class="source-mark">{escape(mark)}</div>'


def render_landing():
    st.markdown("""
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
    """, unsafe_allow_html=True)
    st.subheader("Start an analysis")
    st.caption("Choose a supported file below. The reader detects the format automatically.")
    for col, (mark, name, description, formats) in zip(st.columns(3), [
        ("PA", "Palo Alto Networks", "Policies, objects, network and device settings", ".xml"),
        ("FG", "FortiGate", "Interfaces, policies, VPN and system settings", ".conf / .txt"),
        ("TS", "Technical support file", "File explorer, health checks and diagnostic evidence", ".zip / .tar / .tgz / .tar.gz"),
    ]):
        with col:
            st.markdown(f"""<div class="source-card source-{mark.lower()}">{vendor_card_mark(mark)}
            <h3>{name}</h3><p>{description}</p><span class="source-format">{formats}</span></div>""", unsafe_allow_html=True)
    st.subheader("Upload a file")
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


# ── Progress bar while parsing ────────────────────────────────────────────────
def show_parse_progress(filename: str):
    steps = [
        "Reading file...",
        "Parsing XML structure...",
        "Extracting policies...",
        "Resolving objects...",
        "Building index...",
        "Ready ✓",
    ]
    prog = st.progress(0, text=f"⚙️ Parsing `{filename}`")
    for i, step in enumerate(steps):
        time.sleep(0.12)
        prog.progress((i + 1) / len(steps), text=f"⚙️ {step}")
    time.sleep(0.1)
    prog.empty()


# ── Security: sanitize file content ──────────────────────────────────────────
def sanitize_upload(uploaded_file) -> bytes | None:
    """
    Basic security checks on uploaded file:
    - Size limit (50 MB for config files, 500 MB for TSF ZIP archives)
    - Extension whitelist
    - No executable signatures (config files only — ZIP archives are binary
      by nature and are instead validated by tsf/extractor.py, which does
      real per-member security screening: path traversal, executable
      signatures inside the archive, depth limits, size limits, etc.)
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

    # Executable-signature scan only applies to text config files.
    # ZIP files legitimately start with binary magic bytes (PK\x03\x04)
    # that would otherwise look suspicious to a naive signature check —
    # the real security screening for ZIP contents happens per-member
    # inside tsf/extractor.py.validate_and_extract().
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


# ── Main app ──────────────────────────────────────────────────────────────────
def main():
    # Initialize theme
    if "theme" not in st.session_state:
        st.session_state.theme = "dark"

    # Auth gate
    if not require_auth():
        return

    # Inject CSS
    inject_css()

    # Topbar
    render_topbar()

    mode = st.radio("Workspace", ["Configuration Reader / TSF", "Configuration Comparison", "Log Analyzer"], horizontal=True, key="workspace_mode", label_visibility="collapsed")
    st.caption({"Configuration Reader / TSF": "Inspect a configuration or technical support archive.", "Configuration Comparison": "Review differences between two configuration snapshots.", "Log Analyzer": "Explore diagnostic events, VPN sessions and connection evidence."}[mode])
    if mode == "Log Analyzer":
        render_sidebar(None)
        from views.readable_logs import render
        render()
        return
    if mode == "Configuration Comparison":
        render_sidebar(None)
        from views.config_compare import render_comparison
        render_comparison(sanitize_upload)
        return

    # ── Route based on loaded config / TSF session ────
    # Two independent state flags drive routing:
    #   "parsed_data"   → an .xml/.conf/.txt config is loaded (existing flow)
    #   "tsf_session_id" → a TSF .zip has been extracted (new flow)
    # They are mutually exclusive in practice since "New Config" clears both,
    # and the upload handler below only ever sets one or the other.
    has_config = "parsed_data" in st.session_state
    has_tsf = "tsf_session_id" in st.session_state

    if not has_config and not has_tsf:
        # ── Landing page ───────────────────────────────
        render_sidebar(None)
        uploaded = render_landing()

        if uploaded:
            content = sanitize_upload(uploaded)
            if content:
                name_lower = uploaded.name.lower()

                if name_lower.endswith((".zip", ".tar", ".tgz", ".tar.gz")):
                    # ── TSF package: extract + index, don't touch the
                    # existing config-parsing state at all ──────────────
                    _handle_tsf_upload(content, uploaded.name)
                else:
                    # ── Existing config flow, unchanged ──────────────────
                    show_parse_progress(uploaded.name)
                    st.session_state.raw_content = content
                    st.session_state.filename = uploaded.name
                    if name_lower.endswith(".xml"):
                        st.session_state.vendor = "Palo Alto"
                    else:
                        st.session_state.vendor = "FortiGate"
                    st.session_state.parsed_data = True
                    st.rerun()
        return

    if has_tsf:
        _render_tsf_session()
        return

    # ── Existing config viewer flow (unchanged) ───────
    vendor = st.session_state.get("vendor", "Unknown")
    render_sidebar(vendor)

    # ── Action bar ────────────────────────────────
    col_title, col_badge, col_btn = st.columns([6, 2, 2])
    with col_title:
        st.markdown(
            f"""
        <div class="fw-section-header">
            <div class="dot"></div>
            {vendor} — {escape(str(st.session_state.get('filename','config')))}
        </div>
        """,
            unsafe_allow_html=True,
        )
    with col_badge:
        st.markdown(
            f"""
        <div style="padding-top:8px">
            <span class="fw-badge fw-badge-allow">
                <span class="status-dot-live"></span> Loaded
            </span>
        </div>
        """,
            unsafe_allow_html=True,
        )
    with col_btn:
        st.markdown(
            '<div style="display:flex;justify-content:flex-end;padding-top:4px">',
            unsafe_allow_html=True,
        )
        if st.button("⬅ New Config", key="unload_btn"):
            for k in ["parsed_data", "raw_content", "filename", "vendor"]:
                st.session_state.pop(k, None)
            st.rerun()
        st.markdown("</div>", unsafe_allow_html=True)

    # ── Load actual parsers & render ──────────────
    try:
        content = st.session_state.raw_content

        if vendor == "Palo Alto":
            import xml.etree.ElementTree as ET
            from parsers.palo_policies import PaloPoliciesParser
            from parsers.palo_objects import PaloObjectsParser
            from parsers.palo_network import PaloNetworkParser
            from parsers.palo_device import PaloDeviceParser
            from parsers.palo_dashboard import PaloDashboardParser

            from views.palo_policies_views import render_pa_policies
            from views.palo_objects_views import render_pa_objects
            from views.palo_network_views import render_pa_network
            from views.palo_device_views import render_pa_device
            from views.palo_dashboard_views import render_pa_dashboard

            root = ET.fromstring(content.lstrip(b"\xef\xbb\xbf"))

            main_tabs = st.tabs(
                [
                    "🏠 Dashboard",
                    "📋 Policies",
                    "📦 Objects",
                    "🌐 Network",
                    "⚙️ Device",
                ]
            )
            with main_tabs[0]:
                render_pa_dashboard(PaloDashboardParser(root))
            with main_tabs[1]:
                render_pa_policies(PaloPoliciesParser(root))
            with main_tabs[2]:
                render_pa_objects(PaloObjectsParser(root))
            with main_tabs[3]:
                render_pa_network(PaloNetworkParser(root))
            with main_tabs[4]:
                render_pa_device(PaloDeviceParser(root))

        else:  # FortiGate
            text = content.decode("utf-8", errors="replace")
            from parsers.fortigate import FortiGateParser
            from views.summary_view import render_summary
            from views.interface_view import render_interfaces
            from views.network_view import render_network
            from views.policy_objects_view import render_policy_objects
            from views.security_view import render_security
            from views.vpn_view import render_vpn
            from views.user_view import render_user_auth
            from views.wifi_view import render_wifi
            from views.system_view import render_system
            from views.log_settings_view import render_log_settings

            fg = FortiGateParser(text)

            main_tabs = st.tabs(
                [
                    "🏠 Summary",
                    "🔌 Interfaces",
                    "🌐 Network",
                    "📋 Policy & Objects",
                    "🔒 Security",
                    "🔑 VPN",
                    "👤 User & Auth",
                    "📡 WiFi & Switch",
                    "💻 System",
                    "📊 Log & Report",
                ]
            )
            with main_tabs[0]:
                render_summary(fg)
            with main_tabs[1]:
                render_interfaces(fg.parse_interfaces(), "FortiGate")
            with main_tabs[2]:
                render_network(fg)
            with main_tabs[3]:
                render_policy_objects(fg)
            with main_tabs[4]:
                render_security(fg)
            with main_tabs[5]:
                render_vpn(fg)
            with main_tabs[6]:
                render_user_auth(fg)
            with main_tabs[7]:
                render_wifi(fg)
            with main_tabs[8]:
                render_system(fg)
            with main_tabs[9]:
                render_log_settings(fg)

    except Exception as e:
        st.error(f"❌ Error loading config: {e}")
        import traceback

        with st.expander("🔍 Error details"):
            st.code(traceback.format_exc())



# ── TSF upload / extraction / routing ─────────────────────────────────────────


def _handle_tsf_upload(zip_bytes: bytes, filename: str):
    """
    Validate + extract a TSF ZIP, build the file index, kick off background
    content-indexing, and switch session state into TSF Explorer mode.

    Uses the real progress callback from tsf/extractor.py to drive a live
    Streamlit progress bar rather than the simulated one used for config
    files — TSF extraction can take tens of seconds on large archives, so a
    fake progress bar would be actively misleading.
    """
    st.info("📦 TSF package detected. Preparing analysis environment…")

    progress_bar = st.progress(0, text="Starting extraction…")

    def _on_progress(frac: float, msg: str):
        progress_bar.progress(min(1.0, max(0.0, frac)), text=f"⚙️ {msg}")

    # Opportunistic cleanup of old sessions before creating a new one,
    # so long-running deployments don't accumulate unbounded temp data.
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

    # Build the filename/directory index synchronously (fast — metadata only)
    with st.spinner("Indexing directory structure…"):
        build_file_index(result.session_id, result.session_path)

    # Kick off content indexing in a background thread — the Explorer page
    # renders immediately and shows a progress banner while this runs.
    start_content_indexing(result.session_id)

    st.session_state.tsf_session_id = result.session_id
    st.session_state.tsf_filename = filename
    st.session_state.vendor = "TSF"
    st.session_state.filename = "TSF Package"

    st.success(f"✅ Extracted {result.total_files:,} files. Opening TSF Explorer…")
    st.rerun()


def _render_tsf_session():
    """Render the TSF Explorer page once a TSF session is active."""
    from tsf.extractor import get_session_path
    from views.tsf_explorer import render_tsf_explorer

    session_id = st.session_state.tsf_session_id
    render_sidebar("TSF")

    # ── Action bar (mirrors the config-viewer action bar for consistency) ──
    col_title, col_badge, col_btn = st.columns([6, 2, 2])
    with col_title:
        st.markdown(
            f"""
        <div class="fw-section-header">
            <div class="dot"></div>
            TSF Package — {escape(str(st.session_state.get('tsf_filename', 'package.zip')))}
        </div>
        """,
            unsafe_allow_html=True,
        )
    with col_badge:
        st.markdown(
            """
        <div style="padding-top:8px">
            <span class="fw-badge fw-badge-allow">
                <span class="status-dot-live"></span> Extracted
            </span>
        </div>
        """,
            unsafe_allow_html=True,
        )
    with col_btn:
        st.markdown(
            '<div style="display:flex;justify-content:flex-end;padding-top:4px">',
            unsafe_allow_html=True,
        )
        if st.button("⬅ New Upload", key="tsf_unload_btn"):
            from tsf.extractor import cleanup_session
            from tsf.indexer import drop_index

            cleanup_session(session_id)
            drop_index(session_id)
            for k in [
                "tsf_session_id",
                "tsf_filename",
                "vendor",
                "filename",
                "tsf_open_dirs",
                "tsf_open_file",
                "tsf_preview",
                "tsf_page",
                "tsf_jump_line",
                "tsf_search_q",
                "tsf_search_mode",
                "tsf_fn_results",
                "tsf_ct_results",
            ]:
                st.session_state.pop(k, None)
            st.rerun()
        st.markdown("</div>", unsafe_allow_html=True)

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
        render_tsf_explorer(index_state)
    except Exception as e:
        st.error(f"❌ Error rendering TSF Explorer: {e}")
        import traceback

        with st.expander("🔍 Error details"):
            st.code(traceback.format_exc())


if __name__ == "__main__":
    main()
