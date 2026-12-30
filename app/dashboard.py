
import streamlit as st
import tempfile
import os
import html
import sys
from pathlib import Path
from datetime import datetime, timezone

# Ensure the project root is available for imports
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


from src.dependency_parser import parse_requirements_file

from src.vulnerability_engine import scan_package

from src.ai_investigator import build_evidence_payload, investigate_advisories
from src.verification_engine import verify_repair
import platform

from src.compatibility_engine import recommend_safe_upgrade
from src.patch_generator import generate_patch
from src.patch_applier import apply_patch

# ==========================================================
# 1. PAGE CONFIGURATION AND SESSION STATE
# ==========================================================

st.set_page_config(
    page_title="PatchProof AI | Security Command Center",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

PAGES = [
    "Overview",
    "Dependency Scanner",
    "Vulnerability Intelligence",
    "AI Investigator",
    "Remediation Center",
    "Verification Center",
]


DEFAULTS = {
    "page": "Overview",
    "scan_results": [],
    "dependencies": [],
    "scan_errors": [],
    "uploaded_content": None,
    "uploaded_filename": None,
    "ai_result": None,
    "ai_package": None,
    "last_scan_time": None,
    "verification_result": None,
    "verification_package": "",
    "verification_expected": "",
    "verification_actual": "",
    "remediation_patch": None,
    "remediation_file_path": None,
    "remediation_package": None,
    "remediation_applied": False,
    "remediation_apply_result": None,
}

for key, value in DEFAULTS.items():
    if key not in st.session_state:
        st.session_state[key] = value


def navigate(destination):
    """Change the active dashboard page."""
    st.session_state.page = destination


def reset_scan_state():
    """Clear all data belonging to the previous dependency scan."""

    keys_to_reset = [
        "scan_results",
        "dependencies",
        "scan_errors",
        "uploaded_content",
        "uploaded_filename",
        "ai_result",
        "ai_package",
        "last_scan_time",
        "verification_result",
        "verification_package",
        "verification_expected",
        "verification_actual",
        "remediation_patch",
        "remediation_file_path",
        "remediation_package",
        "remediation_applied",
        "remediation_apply_result",
    ]

    for key in keys_to_reset:
        st.session_state[key] = DEFAULTS[key]

def reset_remediation_selection():
    """Clear previous remediation data when the selected package changes."""
    st.session_state["remediation_patch"] = None
    st.session_state["remediation_package"] = None
    st.session_state["remediation_file_path"] = None
    st.session_state["remediation_applied"] = False
    st.session_state["remediation_apply_result"] = None
    st.session_state["remediation_approval"] = False

# ==========================================================
# 2. VISUAL DESIGN SYSTEM
# ==========================================================

st.markdown(
    """
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap');

:root {
    --background: #080F1D;
    --surface: #142238;
    --surface-raised: #1A2D46;
    --surface-hover: #203955;
    --border: #38516D;
    --text-primary: #FFFFFF;
    --text-secondary: #D5E0EE;
    --text-muted: #B5C5D8;
    --blue: #60A5FA;
    --cyan: #67E8F9;
    --green: #34D399;
    --red: #FB7185;
    --amber: #FBBF24;
}

html, body, [class*="css"] {
    font-family: 'Inter', sans-serif;
}

.stApp {
    background: var(--background);
    color: var(--text-primary);
}

.block-container {
    max-width: 1550px;
    padding-top: 1.35rem;
    padding-bottom: 3rem;
}

.stApp p, .stApp li {
    color: var(--text-secondary);
    line-height: 1.7;
    font-size: 14px;
}

.stApp h1, .stApp h2, .stApp h3, .stApp h4 {
    color: #FFFFFF !important;
    font-weight: 750;
}

[data-testid="stCaptionContainer"],
[data-testid="stCaptionContainer"] p {
    color: var(--text-muted) !important;
    opacity: 1 !important;
    font-size: 12px !important;
}

/* Keep Streamlit's sidebar controls accessible. */
[data-testid="stHeader"] {
    background: transparent !important;
}

[data-testid="stToolbar"] {
    visibility: visible !important;
    opacity: 1 !important;
}

[data-testid="stExpandSidebarButton"],
[data-testid="stSidebarCollapsedControl"] {
    visibility: visible !important;
    opacity: 1 !important;
    pointer-events: auto !important;
}

#MainMenu, footer {
    visibility: hidden;
}

/* SIDEBAR */

[data-testid="stSidebar"] {
    background: #0C1728 !important;
    border-right: 1px solid #344B66;
}

[data-testid="stSidebar"] > div {
    padding: 20px 16px;
}

[data-testid="stSidebar"] hr {
    border-color: #344B66 !important;
}

.brand-area {
    padding: 10px 3px 22px;
}

.brand-logo {
    display: flex;
    align-items: center;
    gap: 12px;
}

.logo-symbol {
    height: 48px;
    width: 48px;
    display: flex;
    justify-content: center;
    align-items: center;
    border-radius: 13px;
    font-size: 25px;
    background: linear-gradient(135deg, #1558A6, #4934A6);
    border: 1px solid #5798E8;
}

.brand-name {
    font-size: 19px;
    font-weight: 800;
    color: #FFFFFF;
}

.brand-subtitle {
    font-size: 9px;
    color: #B8D9FF;
    letter-spacing: 1px;
    margin-top: 4px;
}

.nav-heading {
    font-size: 10px;
    font-weight: 800;
    color: #83B9F8;
    letter-spacing: 1.8px;
    margin: 12px 0;
}

[data-testid="stSidebar"] [data-testid="stRadio"] label {
    padding: 11px 12px;
    border-radius: 9px;
    color: #EAF2FC !important;
    font-size: 13px !important;
    font-weight: 600 !important;
}

[data-testid="stSidebar"] [data-testid="stRadio"] label:hover {
    background: #1B304B !important;
}

.sidebar-panel {
    background: #172A43;
    border: 1px solid #3A5572;
    border-radius: 12px;
    padding: 15px;
    margin: 15px 0;
}

.sidebar-panel h4 {
    font-size: 12px;
    margin-bottom: 9px;
    color: #FFFFFF;
}

.sidebar-panel p {
    font-size: 11px;
    color: #D2DFEE;
    margin: 5px 0;
}

/* TOP BAR */

.topbar {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 12px;
    padding: 8px 0 17px;
    margin-bottom: 22px;
    border-bottom: 1px solid #344B66;
}

.top-brand {
    color: #D3DFEF;
    font-size: 11px;
    font-weight: 800;
    letter-spacing: 1.8px;
}

.top-brand span {
    color: #70B7FF;
}

.live-status {
    color: #A7F3D0;
    background: #103D32;
    border: 1px solid #287A5C;
    padding: 8px 13px;
    border-radius: 30px;
    font-size: 10px;
    font-weight: 800;
    white-space: nowrap;
}

/* HERO */

.hero {
    padding: 36px;
    border-radius: 18px;
    border: 1px solid #38699E;
    background:
        radial-gradient(circle at 85% 20%, rgba(42,130,230,.22), transparent 35%),
        linear-gradient(120deg, #142E4E, #192440);
    margin-bottom: 28px;
}

.hero-tag {
    display: inline-block;
    color: #B7E3FF;
    background: #173F64;
    border: 1px solid #4785B5;
    padding: 7px 12px;
    border-radius: 30px;
    font-size: 10px;
    font-weight: 800;
    letter-spacing: 1.2px;
}

.hero h1 {
    font-size: clamp(28px, 3.5vw, 43px);
    color: #FFFFFF !important;
    line-height: 1.25;
    margin: 18px 0 12px;
    font-weight: 800;
}

.hero h1 span {
    color: #75D5FF;
}

.hero p {
    color: #E0EAF5;
    max-width: 780px;
    font-size: 14px;
}

/* SECTION HEADINGS */

.section-title {
    font-size: 21px;
    color: #FFFFFF;
    font-weight: 800;
    margin: 26px 0 6px;
}

.section-subtitle {
    font-size: 13px;
    color: #BDCDDF;
    margin-bottom: 18px;
}

/* MODULE CARDS */

.module-card {
    background: #172A43;
    border: 1px solid #3B5572;
    border-radius: 14px;
    min-height: 180px;
    padding: 18px;
    margin-bottom: 10px;
    transition: .2s ease;
}

.module-card:hover {
    border-color: #75B9FF;
    background: #203955;
    transform: translateY(-3px);
}

.module-icon {
    width: 44px;
    height: 44px;
    display: flex;
    align-items: center;
    justify-content: center;
    border-radius: 11px;
    font-size: 23px;
    margin-bottom: 14px;
}

.icon-blue { background: #1B4778; }
.icon-purple { background: #49377A; }
.icon-cyan { background: #18546A; }
.icon-orange { background: #67451F; }
.icon-green { background: #155A43; }

.module-card h3 {
    font-size: 14px;
    color: #FFFFFF !important;
}

.module-card p {
    font-size: 12px;
    color: #D0DCEC;
}

/* WORKFLOW */

.workflow-card {
    text-align: center;
    background: #172A43;
    border: 1px solid #3B5572;
    border-radius: 13px;
    min-height: 135px;
    padding: 16px 8px;
}

.workflow-number {
    color: #8BC5FF;
    font-size: 12px;
    font-weight: 800;
}

.workflow-icon {
    font-size: 23px;
    margin: 9px;
}

.workflow-card h4 {
    font-size: 13px;
    color: #FFFFFF;
}

.workflow-card p {
    font-size: 11px;
    color: #D0DCEC;
}

/* PANELS AND METRICS */

.workspace-panel {
    background: #172A43;
    border: 1px solid #3B5572;
    border-radius: 14px;
    padding: 22px;
    margin: 14px 0;
}

.workspace-panel h3 {
    color: #FFFFFF;
    font-size: 18px;
}

.workspace-panel p {
    color: #D0DCEC;
    font-size: 13px;
}

.metric-card {
    background: linear-gradient(145deg, #1A304B, #142238);
    border: 1px solid #405A78;
    border-radius: 14px;
    padding: 20px;
    min-height: 140px;
    margin-bottom: 12px;
    box-shadow: 0 4px 14px rgba(0,0,0,.15);
}

.metric-label {
    font-size: 12px;
    color: #D4E0EF;
    font-weight: 750;
    letter-spacing: .5px;
}

.metric-value {
    font-size: 39px;
    line-height: 1.2;
    font-weight: 800;
    color: #FFFFFF;
    margin-top: 13px;
}

.metric-note {
    font-size: 11px;
    color: #B8C9DD;
    margin-top: 7px;
}

.metric-total { border-top: 4px solid #60A5FA; }
.metric-affected { border-top: 4px solid #FB7185; }
.metric-safe { border-top: 4px solid #34D399; }
.metric-unknown { border-top: 4px solid #FBBF24; }

.metric-affected .metric-value { color: #FF91A2; }
.metric-safe .metric-value { color: #6EE7B7; }
.metric-unknown .metric-value { color: #FCD34D; }

/* RESULT CARDS */

.result-card {
    background: #172A43;
    border: 1px solid #3B5572;
    border-left: 5px solid #60A5FA;
    border-radius: 13px;
    padding: 18px 20px;
    margin: 14px 0;
}

.result-card.affected { border-left-color: #FB7185; }
.result-card.unaffected { border-left-color: #34D399; }
.result-card.unknown { border-left-color: #FBBF24; }

.result-heading {
    font-size: 17px;
    color: #FFFFFF;
    font-weight: 800;
}

.result-version {
    font-size: 13px;
    color: #D0DCEC;
    margin-top: 6px;
}

.status-pill {
    display: inline-block;
    padding: 7px 11px;
    border-radius: 6px;
    font-size: 10px;
    font-weight: 800;
    letter-spacing: .7px;
    margin-top: 11px;
}

.pill-affected {
    color: #FFC1CC;
    background: #542331;
    border: 1px solid #A9475D;
}

.pill-unaffected {
    color: #A7F3D0;
    background: #123D32;
    border: 1px solid #287A5C;
}

.pill-unknown {
    color: #FDE68A;
    background: #493918;
    border: 1px solid #97752A;
}

/* ADVISORIES */

.advisory-card {
    background: #101D30;
    border: 1px solid #405873;
    border-radius: 11px;
    padding: 17px;
    margin: 12px 0;
}

.advisory-heading {
    color: #FFFFFF;
    font-size: 13px;
    font-weight: 800;
}

.advisory-description {
    color: #D5E0EE;
    font-size: 13px;
    line-height: 1.75;
    margin-top: 9px;
}

.fixed-version {
    display: inline-block;
    background: #103B54;
    border: 1px solid #3185AA;
    color: #A9ECFF;
    padding: 6px 10px;
    border-radius: 6px;
    font-size: 12px;
    font-weight: 700;
    margin: 7px 5px 0 0;
}

/* BUTTONS */

.stButton > button {
    width: 100%;
    min-height: 44px;
    border-radius: 9px;
    background: #18599B;
    color: #FFFFFF !important;
    border: 1px solid #478AC8;
    font-size: 13px;
    font-weight: 750;
    transition: .2s;
}

.stButton > button p,
.stButton > button span {
    color: #FFFFFF !important;
    font-weight: 700 !important;
}

.stButton > button:hover {
    background: #216DB7;
    border-color: #8ACBFF;
}

.stButton > button:disabled {
    color: #D5E0EE !important;
    background: #33465D !important;
    opacity: 1 !important;
}

/* INPUTS */

.stTextInput input,
.stTextArea textarea {
    background: #142238 !important;
    color: #FFFFFF !important;
    border: 1px solid #4A6583 !important;
    border-radius: 9px !important;
}

.stTextInput input::placeholder,
.stTextArea textarea::placeholder {
    color: #A9BAD0 !important;
}

.stTextInput label,
.stTextArea label,
.stSelectbox label,
.stFileUploader label {
    color: #F1F5F9 !important;
    font-weight: 700 !important;
}

[data-testid="stSelectbox"] > div > div {
    background: #172A43 !important;
    color: #FFFFFF !important;
    border-color: #4A6583 !important;
}

/* FILE UPLOADER */

[data-testid="stFileUploader"] {
    background: #142238;
    border: 1px dashed #6487AD;
    border-radius: 12px;
    padding: 14px;
}

[data-testid="stFileUploader"] section {
    background: #1A304B;
}

[data-testid="stFileUploader"] small {
    color: #D5E0EE !important;
}

[data-testid="stFileUploader"] button {
    color: #FFFFFF !important;
    background: #245B91 !important;
}

/* EXPANDERS */

[data-testid="stExpander"] {
    background: #172A43 !important;
    border: 1px solid #405873 !important;
    border-radius: 12px !important;
    overflow: hidden;
}

[data-testid="stExpander"] details,
[data-testid="stExpander"] summary {
    background: #172A43 !important;
    color: #FFFFFF !important;
}

[data-testid="stExpander"] summary p,
[data-testid="stExpander"] summary span {
    color: #FFFFFF !important;
    font-weight: 700 !important;
}

[data-testid="stExpander"] [data-testid="stExpanderDetails"] {
    background: #111F33 !important;
    color: #E5EDF7 !important;
}



/* =====================================================
   PATCHPROOF AI — GLOBAL READABILITY & CONTRAST SYSTEM
   ===================================================== */

:root {
    color-scheme: dark;
    --pp-bg: #080F1D;
    --pp-surface: #17263A;
    --pp-surface-2: #1B3048;
    --pp-input: #101F33;
    --pp-border: #526B87;
    --pp-text: #F1F5F9;
    --pp-muted: #CBD5E1;
    --pp-cyan: #83DEFF;
    --pp-green: #86EFAC;
    --pp-amber: #FCD34D;
    --pp-red: #FDA4AF;
}

/* Main application */
.stApp,
[data-testid="stAppViewContainer"] {
    background: var(--pp-bg) !important;
    color: var(--pp-text) !important;
}

/* Global readable text */
.stApp p,
.stApp li,
.stApp label,
.stApp small,
.stApp .stMarkdown,
.stApp [data-testid="stMarkdownContainer"] p,
.stApp [data-testid="stMarkdownContainer"] li {
    color: var(--pp-text) !important;
    opacity: 1 !important;
    line-height: 1.7 !important;
}

.stApp h1,
.stApp h2,
.stApp h3,
.stApp h4,
.stApp h5,
.stApp strong,
.stApp b {
    color: #FFFFFF !important;
    opacity: 1 !important;
}

.stApp [data-testid="stCaptionContainer"],
.stApp [data-testid="stCaptionContainer"] * {
    color: var(--pp-muted) !important;
    opacity: 1 !important;
}

/* All common content panels */
[data-testid="stVerticalBlockBorderWrapper"],
[data-testid="stContainer"],
[data-testid="stExpander"],
[data-testid="stExpander"] details,
[data-testid="stExpander"] summary,
[data-testid="stExpanderDetails"] {
    background-color: var(--pp-surface) !important;
    border-color: var(--pp-border) !important;
    color: var(--pp-text) !important;
}

/* Expander content */
[data-testid="stExpander"] p,
[data-testid="stExpander"] span,
[data-testid="stExpander"] label,
[data-testid="stExpander"] summary * {
    color: var(--pp-text) !important;
    opacity: 1 !important;
}

/* Alerts — use dark neutral panels */
[data-testid="stAlert"] {
    background: #172B43 !important;
    border: 1px solid #58718D !important;
    border-radius: 11px !important;
    opacity: 1 !important;
}

[data-testid="stAlert"] p,
[data-testid="stAlert"] span,
[data-testid="stAlert"] strong,
[data-testid="stAlert"] li,
[data-testid="stAlert"] div {
    color: #FFFFFF !important;
    opacity: 1 !important;
    font-weight: 600 !important;
}

/* Inputs */
.stTextInput input,
.stTextArea textarea,
[data-testid="stNumberInput"] input {
    background: var(--pp-input) !important;
    color: #FFFFFF !important;
    -webkit-text-fill-color: #FFFFFF !important;
    border: 1px solid #6487AD !important;
    caret-color: var(--pp-cyan) !important;
    opacity: 1 !important;
}

.stTextInput input::placeholder,
.stTextArea textarea::placeholder {
    color: #C0D0E1 !important;
    -webkit-text-fill-color: #C0D0E1 !important;
    opacity: 1 !important;
}

.stTextInput label,
.stTextArea label,
[data-testid="stNumberInput"] label,
[data-testid="stSelectbox"] label,
[data-testid="stMultiSelect"] label,
[data-testid="stFileUploader"] label {
    color: #FFFFFF !important;
    opacity: 1 !important;
}

/* Select boxes and dropdowns */
[data-testid="stSelectbox"] div,
[data-testid="stMultiSelect"] div,
[data-baseweb="select"] *,
[data-baseweb="popover"],
[data-baseweb="menu"],
[data-baseweb="menu"] li {
    color: #FFFFFF !important;
}

[data-baseweb="select"] > div {
    background: var(--pp-input) !important;
    border-color: #6487AD !important;
}

/* File uploader */
[data-testid="stFileUploader"] {
    background: var(--pp-surface) !important;
    border: 1px dashed #6487AD !important;
}

[data-testid="stFileUploader"] section {
    background: #1B3048 !important;
}

[data-testid="stFileUploader"] p,
[data-testid="stFileUploader"] span,
[data-testid="stFileUploader"] small {
    color: #FFFFFF !important;
    opacity: 1 !important;
}

/* Buttons */
.stButton button,
.stDownloadButton button {
    background: #245B91 !important;
    color: #FFFFFF !important;
    border: 1px solid #76B9ED !important;
    opacity: 1 !important;
}

.stButton button *,
.stDownloadButton button * {
    color: #FFFFFF !important;
}

/* Code, JSON and patch previews */
[data-testid="stCodeBlock"],
[data-testid="stCodeBlock"] pre,
[data-testid="stCodeBlock"] code,
[data-testid="stJson"] {
    background: #091525 !important;
    color: #EAF4FF !important;
    border: 1px solid #526B87 !important;
    opacity: 1 !important;
}

[data-testid="stCodeBlock"] span {
    opacity: 1 !important;
}

/* Tables and dataframe */
[data-testid="stDataFrame"],
[data-testid="stTable"],
[data-testid="stDataFrame"] * {
    color: #F1F5F9 !important;
}

[data-testid="stDataFrame"] {
    background: var(--pp-surface) !important;
}

/* Technical identifiers and versions */
.fixed-version,
.pill-affected,
.pill-safe,
.pill-unknown {
    opacity: 1 !important;
    font-weight: 750 !important;
}

/* Custom content cards */
.advisory-card,
.sidebar-panel,
.result-card,
.module-card {
    background: #17263A !important;
    border-color: #526B87 !important;
}

.advisory-heading,
.module-card h3,
.result-card h3 {
    color: #FFFFFF !important;
}

.advisory-description,
.module-card p,
.result-card p {
    color: #E2EAF4 !important;
}

/* Focus indicators */
.stTextInput input:focus,
.stTextArea textarea:focus,
[data-baseweb="select"] > div:focus-within {
    border-color: #83DEFF !important;
    box-shadow: 0 0 0 2px rgba(131, 222, 255, 0.2) !important;
}

/* Sidebar */
[data-testid="stSidebar"] {
    background: #0C1728 !important;
}

[data-testid="stSidebar"] * {
    opacity: 1 !important;
}

[data-testid="stSidebar"] p,
[data-testid="stSidebar"] label,
[data-testid="stSidebar"] span {
    color: #EAF2FC !important;
}

/* Remove unwanted faded text */
.stApp [disabled],
.stApp [aria-disabled="true"] {
    opacity: 0.85 !important;
}


/* CODE / JSON / PATCH PREVIEWS */

[data-testid="stCodeBlock"],
[data-testid="stCodeBlock"] pre,
[data-testid="stCodeBlock"] code,
[data-testid="stJson"] {
    background: #091525 !important;
    color: #EAF4FF !important;
    border: 1px solid #405873 !important;
    border-radius: 9px !important;
}

[data-testid="stCodeBlock"] pre,
[data-testid="stCodeBlock"] code {
    color: #EAF4FF !important;
    opacity: 1 !important;
}

[data-testid="stCodeBlock"] span {
    opacity: 1 !important;
}

/* TEXT INPUT AND TEXT AREA READABILITY */

.stTextInput input,
.stTextArea textarea {
    background: #101F33 !important;
    color: #FFFFFF !important;
    -webkit-text-fill-color: #FFFFFF !important;
    border: 1px solid #6487AD !important;
    border-radius: 9px !important;
    caret-color: #67E8F9 !important;
}

.stTextInput input:focus,
.stTextArea textarea:focus {
    border-color: #67E8F9 !important;
    box-shadow: 0 0 0 2px rgba(103, 232, 249, 0.18) !important;
}

.stTextInput input::placeholder,
.stTextArea textarea::placeholder {
    color: #B8C9DD !important;
    -webkit-text-fill-color: #B8C9DD !important;
    opacity: 1 !important;
}


/* FOOTER */

.footer {
    text-align: center;
    color: #B5C5D8;
    font-size: 11px;
    padding: 22px 5px;
    border-top: 1px solid #344B66;
    margin-top: 30px;
}

@media(max-width: 900px) {
    .hero { padding: 23px; }
    .metric-value { font-size: 30px; }
    .module-card { min-height: 150px; }
}
</style>
""",
    unsafe_allow_html=True,
)


# ==========================================================
# 3. REUSABLE DISPLAY FUNCTIONS
# ==========================================================

def safe_text(value, fallback="Not available"):
    """Convert a value to safe display text."""
    if value is None or value == "":
        return fallback
    return str(value)

def display_bullet_list(value, empty_message="No limitations reported."):
    """Display AI-generated list data as readable bullet points."""

    if isinstance(value, list):
        items = [
            str(item).strip()
            for item in value
            if isinstance(item, str) and item.strip()
        ]

    elif isinstance(value, str) and value.strip():
        items = [value.strip()]

    else:
        items = []

    if not items:
        st.caption(empty_message)
        return

    for item in items:
        st.markdown(f"- {html.escape(item)}")

def page_header(tag, title, description):
    st.markdown(
        f"""
        <div class="hero">
            <div class="hero-tag">{html.escape(str(tag))}</div>
            <h1>{title}</h1>
            <p>{html.escape(str(description))}</p>
        </div>
        """,
        unsafe_allow_html=True,
    )


def section_heading(title, subtitle=None):
    st.markdown(
        f'<div class="section-title">{html.escape(str(title))}</div>',
        unsafe_allow_html=True,
    )
    if subtitle:
        st.markdown(
            f'<div class="section-subtitle">{html.escape(str(subtitle))}</div>',
            unsafe_allow_html=True,
        )


def metric_card(label, value, note, css_class):
    st.markdown(
        f"""
        <div class="metric-card {css_class}">
            <div class="metric-label">{html.escape(str(label))}</div>
            <div class="metric-value">{html.escape(str(value))}</div>
            <div class="metric-note">{html.escape(str(note))}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def status_class(status):
    normalized = str(status).lower()

    if normalized == "affected":
        return "affected", "pill-affected", "AFFECTED"
    if normalized == "unaffected":
        return "unaffected", "pill-unaffected", "UNAFFECTED"
    return "unknown", "pill-unknown", normalized.upper() or "UNKNOWN"


def render_result_card(dependency, result):
    name = safe_text(dependency.get("name"), "Unknown package")
    version = safe_text(dependency.get("pinned_version"), "Not pinned")
    status = result.get("status", "unknown")

    card_class, pill_class, label = status_class(status)

    st.markdown(
        f"""
        <div class="result-card {card_class}">
            <div class="result-heading">{html.escape(name)}</div>
            <div class="result-version">
                Requirement version: {html.escape(version)}
            </div>
            <span class="status-pill {pill_class}">{html.escape(label)}</span>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_advisories(result):
    """Render grouped OSV evidence with defensive handling of missing fields."""
    groups = result.get("advisories", [])

    if not isinstance(groups, list) or not groups:
        st.caption("No advisory groups were returned for this package.")
        return

    for index, group in enumerate(groups, start=1):
        if not isinstance(group, dict):
            continue

        ids = group.get("ids", [])
        if not isinstance(ids, list):
            ids = []

        group_status = safe_text(group.get("status"), "unknown").upper()

        st.markdown(
            f"**Advisory group {index} · {html.escape(group_status)}**"
        )
        st.code(", ".join(str(item) for item in ids) or "No IDs supplied")

        records = group.get("records", [])
        if not isinstance(records, list):
            records = []

        summaries = []
        fixed_versions = []
        aliases = []

        for record in records:
            if not isinstance(record, dict):
                continue

            summary = record.get("summary")
            if isinstance(summary, str) and summary.strip():
                summaries.append(summary.strip())

            record_fixed = record.get("fixed_versions", [])
            if isinstance(record_fixed, list):
                fixed_versions.extend(
                    str(version) for version in record_fixed if version
                )

            record_aliases = record.get("aliases", [])
            if isinstance(record_aliases, list):
                aliases.extend(
                    str(alias) for alias in record_aliases if alias
                )

        summaries = list(dict.fromkeys(summaries))
        fixed_versions = list(dict.fromkeys(fixed_versions))
        aliases = list(dict.fromkeys(aliases))

        if summaries:
            for summary in summaries:
                st.markdown(
                    f"""
                    <div class="advisory-card">
                        <div class="advisory-heading">Vulnerability description</div>
                        <div class="advisory-description">
                            {html.escape(summary)}
                        </div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )
        else:
            st.caption("No descriptive summary was supplied in these OSV records.")

        if fixed_versions:
            st.markdown("**Fixed versions reported by the retrieved evidence**")
            pills = "".join(
                f'<span class="fixed-version">{html.escape(version)}</span>'
                for version in fixed_versions
            )
            st.markdown(pills, unsafe_allow_html=True)

        if aliases:
            st.caption("Aliases: " + ", ".join(aliases))

        raw_records = [
            record.get("raw_advisory")
            for record in records
            if isinstance(record, dict) and record.get("raw_advisory")
        ]

        if raw_records:
            with st.expander(f"Inspect raw OSV evidence · Group {index}"):
                for record_index, raw in enumerate(raw_records, start=1):
                    st.markdown(f"**OSV record {record_index}**")
                    st.json(raw)


def get_scan_counts(results):
    total = len(results)
    affected = sum(
        item.get("scan", {}).get("status") == "affected"
        for item in results
    )
    unaffected = sum(
        item.get("scan", {}).get("status") == "unaffected"
        for item in results
    )
    unknown = total - affected - unaffected
    return total, affected, unaffected, unknown


def render_scan_metrics(results):
    total, affected, unaffected, unknown = get_scan_counts(results)
    columns = st.columns(4, gap="medium")

    metric_data = [
        ("PACKAGES SCANNED", total, "Pinned dependencies analysed", "metric-total"),
        ("AFFECTED", affected, "Affected by retrieved OSV evidence", "metric-affected"),
        ("UNAFFECTED", unaffected, "No supported affected range found", "metric-safe"),
        ("UNKNOWN", unknown, "Status could not be determined", "metric-unknown"),
    ]

    for column, data in zip(columns, metric_data):
        with column:
            metric_card(*data)


def render_scan_scope_note():
    st.caption(
        "Scope: results reflect retrieved OSV evidence and supported version "
        "ranges. An UNAFFECTED result is not a guarantee that the entire "
        "application or its complete dependency tree is secure."
    )


def get_affected_items(results):
    return [
        item for item in results
        if item.get("scan", {}).get("status") == "affected"
    ]


# ==========================================================
# 4. SIDEBAR NAVIGATION
# ==========================================================

with st.sidebar:
    st.markdown(
        """
        <div class="brand-area">
            <div class="brand-logo">
                <div class="logo-symbol">🛡️</div>
                <div>
                    <div class="brand-name">PatchProof AI</div>
                    <div class="brand-subtitle">
                        INTELLIGENT DEPENDENCY SECURITY
                    </div>
                </div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    st.divider()
    st.markdown('<div class="nav-heading">MAIN WORKSPACE</div>', unsafe_allow_html=True)

    nav_labels = {
        "Overview": "⌂  Overview",
        "Dependency Scanner": "⌕  Dependency Scanner",
        "Vulnerability Intelligence": "◈  Vulnerability Intelligence",
        "AI Investigator": "✧  AI Investigator",
        "Remediation Center": "⚙  Remediation Center",
        "Verification Center": "✓  Verification Center",
    }

    st.radio(
        "Navigation",
        PAGES,
        key="page",
        label_visibility="collapsed",
        format_func=lambda value: nav_labels[value],
    )

    st.divider()

    scan_count = len(st.session_state.scan_results)
    affected_count = sum(
        item.get("scan", {}).get("status") == "affected"
        for item in st.session_state.scan_results
    )

    scan_status = "Scan not run" if not scan_count else "Results available"

    st.markdown(
        f"""
        <div class="sidebar-panel">
            <h4>◉ WORKSPACE STATUS</h4>
            <p>● Dashboard interface available</p>
            <p>Scan state: {html.escape(scan_status)}</p>
            <p>Packages scanned: {scan_count}</p>
            <p>Affected packages: {affected_count}</p>
        </div>
        <div class="sidebar-panel">
            <h4>⚡ ATOM HACKATHON 2026</h4>
            <p>BUILD · INNOVATE · SECURE</p>
            <p>Evidence-driven dependency security</p>
        </div>
        """,
        unsafe_allow_html=True,
    )

    if st.button("↻ Clear current scan", key="clear_scan"):
        reset_scan_state()
        st.rerun()

    st.caption("PATCHPROOF AI · PROJECT MVP")


# ==========================================================
# 5. TOP BAR
# ==========================================================

page = st.session_state.page

st.markdown(
    f"""
    <div class="topbar">
        <div class="top-brand">
            SECURITY <span>/ {html.escape(page.upper())}</span>
        </div>
        <div class="live-status">● DASHBOARD AVAILABLE</div>
    </div>
    """,
    unsafe_allow_html=True,
)


# ==========================================================
# 6. OVERVIEW
# ==========================================================

if page == "Overview":
    page_header(
        "AI-POWERED DEPENDENCY SECURITY",
        "Find vulnerabilities.<br>Prove your <span>remediation.</span>",
        "Detect Python dependency vulnerabilities, inspect OSV evidence, "
        "use local AI to explain findings, and verify proposed repairs.",
    )

    if st.session_state.scan_results:
        section_heading("Latest Scan Snapshot", "Summary of your most recent dependency scan.")
        render_scan_metrics(st.session_state.scan_results)

        if st.session_state.last_scan_time:
            st.caption(f"Last scan completed: {st.session_state.last_scan_time}")

        st.button(
            "Open Dependency Scanner →",
            key="overview_open_scanner",
            on_click=navigate,
            args=("Dependency Scanner",),
        )
    else:
        st.info("No scan results yet. Open Dependency Scanner to analyse a requirements file.")

    section_heading("Security Operations", "Choose a module to open its workspace.")

    modules = [
        ("🔍", "Dependency Scanner", "Inspect Python dependency files.", "icon-blue"),
        ("🛡️", "Vulnerability Intelligence", "Explore OSV advisory evidence.", "icon-purple"),
        ("🧠", "AI Investigator", "Generate evidence-based explanations.", "icon-cyan"),
        ("⚙️", "Remediation Center", "Review the remediation workflow and current limitations.", "icon-orange"),
        ("✅", "Verification Center", "Check a proposed repair against fresh OSV evidence.", "icon-green"),
    ]

    columns = st.columns(5, gap="medium")

    for column, module in zip(columns, modules):
        icon, title, description, css_class = module

        with column:
            st.markdown(
                f"""
                <div class="module-card">
                    <div class="module-icon {css_class}">{icon}</div>
                    <h3>{html.escape(title)}</h3>
                    <p>{html.escape(description)}</p>
                </div>
                """,
                unsafe_allow_html=True,
            )
            st.button(
                "Open workspace →",
                key=f"overview_{title}",
                on_click=navigate,
                args=(title,),
            )

    section_heading("How PatchProof Works", "The current high-level workflow.")

    workflow = [
        ("01", "🔍", "Scan", "Parse pinned dependencies"),
        ("02", "🛡️", "Investigate", "Retrieve OSV evidence"),
        ("03", "🧠", "Explain", "Analyse evidence with local AI"),
        ("04", "⚙️", "Remediate", "Prepare and review changes"),
        ("05", "✓", "Verify", "Run a fresh security check"),
    ]

    columns = st.columns(5, gap="small")

    for column, step in zip(columns, workflow):
        number, icon, title, description = step
        with column:
            st.markdown(
                f"""
                <div class="workflow-card">
                    <div class="workflow-number">{number}</div>
                    <div class="workflow-icon">{icon}</div>
                    <h4>{html.escape(title)}</h4>
                    <p>{html.escape(description)}</p>
                </div>
                """,
                unsafe_allow_html=True,
            )

    st.markdown(
        """
        <div class="workspace-panel">
            <div class="hero-tag">CORE SECURITY PRINCIPLE</div>
            <h3>Don't just generate a patch. Prove the repair.</h3>
            <p>
                PatchProof combines deterministic vulnerability analysis,
                evidence-based AI explanations, human-reviewed remediation
                and a separate verification step.
            </p>
        </div>
        """,
        unsafe_allow_html=True,
    )


# ==========================================================
# 7. DEPENDENCY SCANNER
# ==========================================================

elif page == "Dependency Scanner":
    page_header(
        "DEPENDENCY ANALYSIS",
        "🔍 Dependency Scanner",
        "Upload a Python requirements file and check pinned dependencies "
        "against known OSV vulnerability information.",
    )

    section_heading(
        "Upload requirements",
        "The current scanner analyses dependencies with an exact package==version pin.",
    )

    uploaded_file = st.file_uploader(
        "Choose requirements.txt",
        type=["txt"],
        help="Upload a UTF-8 requirements file. The current scan path requires exact pinned versions.",
        key="requirements_upload",
    )

    if uploaded_file is not None:
        try:
            content = uploaded_file.getvalue().decode("utf-8-sig")

            st.success(f"File loaded: {uploaded_file.name}")

            with st.expander("Preview uploaded requirements"):
                st.code(content, language="text")

            if st.button(
                "🚀 Analyse Dependencies",
                type="primary",
                key="run_dependency_scan",
            ):
                temp_path = None

                # Clear all previous scan-dependent results.
                reset_scan_state()
                try:
                    with tempfile.NamedTemporaryFile(
                        mode="w",
                        suffix=".txt",
                        encoding="utf-8",
                        delete=False,
                    ) as temp_file:
                        temp_file.write(content)
                        temp_path = temp_file.name

                    parsed = parse_requirements_file(temp_path)

                    dependencies = parsed.get("dependencies", [])
                    errors = parsed.get("errors", [])

                    st.session_state.dependencies = dependencies
                    st.session_state.scan_errors = errors
                    st.session_state.uploaded_content = content
                    st.session_state.uploaded_filename = uploaded_file.name

                    pinned = [
                        dependency for dependency in dependencies
                        if dependency.get("pinned_version")
                    ]

                    results = []

                    if not pinned:
                        st.warning(
                            "No exactly pinned dependencies were found. "
                            "The current scan workflow requires package==version."
                        )
                    else:
                        progress = st.progress(0)
                        progress_text = st.empty()

                        for index, dependency in enumerate(pinned):
                            package = dependency.get("name", "unknown")
                            version = dependency.get("pinned_version")

                            progress_text.info(f"Scanning {package} {version}...")

                            try:
                                scan_result = scan_package(package, version)

                                if not isinstance(scan_result, dict):
                                    scan_result = {
                                        "status": "unknown",
                                        "error": "Scanner returned an unexpected result format.",
                                        "advisories": [],
                                    }

                            except Exception as package_error:
                                # Keep the overall scan running if one package fails.
                                scan_result = {
                                    "status": "unknown",
                                    "error": str(package_error),
                                    "advisories": [],
                                }

                            results.append(
                                {
                                    "dependency": dependency,
                                    "scan": scan_result,
                                }
                            )

                            progress.progress((index + 1) / len(pinned))

                        st.session_state.scan_results = results
                        st.session_state.last_scan_time = datetime.now().astimezone().strftime(
                            "%d %b %Y, %I:%M:%S %p %Z"
                        )
                        progress_text.success("Dependency analysis completed.")

                    if errors:
                        st.warning(f"{len(errors)} dependency parsing issue(s) were reported.")

                    st.rerun()

                except Exception as error:
                    st.error(f"Analysis failed: {error}")

                finally:
                    if temp_path and os.path.exists(temp_path):
                        try:
                            os.remove(temp_path)
                        except OSError:
                            pass

        except UnicodeDecodeError:
            st.error("The uploaded file must be UTF-8 encoded.")

    results = st.session_state.scan_results

    if results:
        section_heading(
            "Security Scan Results",
            f"File: {st.session_state.uploaded_filename or 'Uploaded requirements'}",
        )

        render_scan_metrics(results)

        st.markdown("---")

        section_heading(
            "Dependency Risk Breakdown",
            "Expand a package to inspect the retrieved vulnerability evidence.",
        )

        for item in results:
            dependency = item.get("dependency", {})
            scan_result = item.get("scan", {})
            package_name = safe_text(dependency.get("name"), "Unknown package")
            package_version = safe_text(dependency.get("pinned_version"), "Unknown")
            status_value = scan_result.get("status", "unknown")

            render_result_card(dependency, scan_result)

            with st.expander(
                f"View evidence · {package_name} {package_version}",
                expanded=(status_value == "affected"),
            ):
                if scan_result.get("error"):
                    st.error(str(scan_result["error"]))

                if status_value == "affected":
                    st.error("Affected by one or more retrieved OSV records.")
                elif status_value == "unaffected":
                    st.success(
                        "No affected supported OSV ranges were found in this retrieved scan."
                    )
                else:
                    st.warning(
                        "The vulnerability status could not be determined from the available evidence."
                    )

                render_advisories(scan_result)

        if st.session_state.scan_errors:
            with st.expander("Dependency parsing issues"):
                st.json(st.session_state.scan_errors)

        render_scan_scope_note()


# ==========================================================
# 8. VULNERABILITY INTELLIGENCE
# ==========================================================

elif page == "Vulnerability Intelligence":
    page_header(
        "SECURITY EVIDENCE",
        "🛡️ Vulnerability Intelligence",
        "Inspect advisory identifiers, descriptions, aliases, fixed versions "
        "and original OSV records.",
    )

    results = st.session_state.scan_results

    if not results:
        st.info("Run a dependency scan first to populate this workspace.")
    else:
        render_scan_metrics(results)
        section_heading("Advisory Intelligence", "Browse package-level evidence from the latest scan.")

        affected_items = get_affected_items(results)
        if affected_items:
            st.warning(f"{len(affected_items)} package(s) have affected status in the retrieved scan.")
        else:
            st.success("No packages were marked affected in the current scan results.")

        for item in results:
            dependency = item.get("dependency", {})
            scan_result = item.get("scan", {})
            package_name = safe_text(dependency.get("name"), "Unknown package")
            package_version = safe_text(dependency.get("pinned_version"), "Unknown")

            render_result_card(dependency, scan_result)

            with st.expander(f"Inspect {package_name} {package_version} advisory records"):
                render_advisories(scan_result)

        render_scan_scope_note()


# ==========================================================
# 9. AI INVESTIGATOR
# ==========================================================

elif page == "AI Investigator":
    page_header(
        "LOCAL AI INVESTIGATION",
        "AI Investigator",
        "Use your local Qwen model to explain structured OSV evidence. "
        "The AI explanation is supplementary to the original advisory records.",
    )

    results = st.session_state.scan_results

    if not results:
        st.info("Run a dependency scan first.")

    else:
        affected_items = get_affected_items(results)

        if not affected_items:
            st.info("No affected packages are available for investigation.")

        else:
            options = [
                f"{item['dependency'].get('name', 'Unknown')} "
                f"{item['dependency'].get('pinned_version', 'Unknown')}"
                for item in affected_items
            ]

            selected = st.selectbox(
                "Select affected package",
                options,
            )

            selected_index = options.index(selected)
            selected_item = affected_items[selected_index]
            selected_package_key = selected

            # Reset previous results when package selection changes.
            if st.session_state.ai_package != selected_package_key:
                st.session_state.ai_result = None
                st.session_state.ai_package = selected_package_key

            # Run the AI investigation only after explicit user action.
            if st.button(
                "Investigate with local AI",
                type="primary",
                key="run_ai_investigation",
            ):
                with st.spinner(
                    "Investigating advisory evidence using local AI..."
                ):
                    try:
                        evidence = build_evidence_payload(
                            selected_item["scan"]
                        )

                        investigation = investigate_advisories(evidence)

                        st.session_state.ai_result = investigation
                        st.session_state.ai_package = selected_package_key

                    except Exception as error:
                        st.session_state.ai_result = {
                            "status": "error",
                            "error": str(error),
                        }
                        st.session_state.ai_package = selected_package_key

            # Read the result for the currently selected package.
            ai_result = st.session_state.get("ai_result")

            if (
                ai_result is not None
                and not isinstance(ai_result, dict)
            ):
                st.session_state.ai_result = None
                ai_result = None

                st.warning(
                    "Previous AI investigation data was invalid. "
                    "Please run the investigation again."
                )

            if st.session_state.ai_package == selected_package_key:

                if isinstance(ai_result, dict):

                    if ai_result.get("status") == "success":

                        analysis = ai_result.get("analysis", {})

                        if not isinstance(analysis, dict):
                            st.error(
                                "AI returned an invalid analysis structure."
                            )

                        else:
                            st.success("AI investigation completed.")

                            section_heading("Executive Summary")

                            executive_summary = safe_text(
                                analysis.get("executive_summary"),
                                "No executive summary was returned.",
                            )

                            st.markdown(
                                f"""
                                <div class="workspace-panel">
                                    <h3>Investigation summary</h3>
                                    <p>{html.escape(executive_summary)}</p>
                                </div>
                                """,
                                unsafe_allow_html=True,
                            )

                            findings = analysis.get("findings", [])

                            if not isinstance(findings, list):
                                findings = []

                            section_heading(
                                "Security Findings",
                                f"{len(findings)} finding(s) returned.",
                            )

                            if not findings:
                                st.info(
                                    "The AI investigator did not return "
                                    "individual findings."
                                )

                            else:
                                for index, finding in enumerate(
                                    findings,
                                    start=1,
                                ):
                                    if not isinstance(finding, dict):
                                        continue

                                    title = safe_text(
                                        finding.get("title"),
                                        "Security finding",
                                    )

                                    with st.expander(
                                        f"{index}. {title}"
                                    ):
                                        st.markdown("**Explanation**")

                                        st.write(
                                            safe_text(
                                                finding.get("explanation")
                                            )
                                        )

                                        st.markdown("**Advisory IDs**")

                                        advisory_ids = finding.get(
                                            "advisory_ids",
                                            [],
                                        )

                                        if isinstance(advisory_ids, list):
                                            st.write(
                                                ", ".join(
                                                    str(value)
                                                    for value in advisory_ids
                                                )
                                            )
                                        else:
                                            st.write(advisory_ids)

                                        st.markdown(
                                            "**Evidence-backed fixed versions**"
                                        )

                                        fixed_versions = finding.get(
                                            "fixed_versions",
                                            [],
                                        )

                                        if isinstance(fixed_versions, list):
                                            st.write(
                                                ", ".join(
                                                    str(value)
                                                    for value in fixed_versions
                                                )
                                            )
                                        else:
                                            st.write(fixed_versions)

                                        st.markdown("**Limitations**")

                                        display_bullet_list(
                                            finding.get("limitations", []),
                                            "No specific limitations "
                                            "reported for this finding.",
                                        )

                            section_heading("Overall Limitations")

                            display_bullet_list(
                                analysis.get("overall_limitations", []),
                                "No overall limitations were supplied.",
                            )

                            st.caption(
                                "AI-generated explanations may be incomplete "
                                "or inaccurate. Use the original OSV advisory "
                                "records as the evidence source."
                            )

                    else:
                        error_message = str(
                            ai_result.get(
                                "error",
                                "AI investigation could not be completed.",
                            )
                        )

                        error_lower = error_message.lower()

                        if (
                            "ollama connection failed" in error_lower
                            or "unavailable in this environment" in error_lower
                            or "not configured in this deployment" in error_lower
                        ):
                            st.warning(
                                "Local AI Investigator is unavailable "
                                "in this deployment."
                            )

                            st.info(
                                "The AI Investigator requires an Ollama "
                                "service. Streamlit Cloud cannot access "
                                "Ollama running on your personal computer "
                                "through localhost. Run PatchProof AI locally "
                                "with Ollama to use AI-assisted investigation. "
                                "Vulnerability scanning and original OSV "
                                "security evidence remain available."
                            )

                        elif "timed out" in error_lower:
                            st.warning(
                                "AI investigation timed out. Original OSV "
                                "security evidence remains available."
                            )

                        else:
                            st.error(error_message)

                else:
                    st.caption(
                        "Select an affected package and click "
                        "'Investigate with local AI' to begin."
                    )

# ==========================================================
# 10. REMEDIATION CENTER
# ==========================================================


elif page == "Remediation Center":
    page_header(
        "CONTROLLED REMEDIATION",
        "Remediation Center",
        "Generate evidence-backed upgrades and apply them only after human approval.",
    )

    results = st.session_state.scan_results

    # Initialize remediation state.
    remediation_defaults = {
        "remediation_patch": None,
        "remediation_package": None,
        "remediation_file_path": None,
        "remediation_applied": False,
        "remediation_apply_result": None,
    }

    for key, value in remediation_defaults.items():
        if key not in st.session_state:
            st.session_state[key] = value

    if not results:
        st.info("Run a dependency scan first.")

    else:
        section_heading(
            "Scanned Dependencies",
            "Review the current dependency status before planning upgrades.",
        )

        for item in results:
            render_result_card(
                item.get("dependency", {}),
                item.get("scan", {}),
            )

        affected_items = [
            item for item in results
            if item.get("scan", {}).get("status") == "affected"
            and item.get("dependency", {}).get("pinned_version")
        ]

        st.divider()

        section_heading(
            "Safe Upgrade Recommendation",
            "Select an affected dependency to find a compatible, evidence-backed version.",
        )

        if not affected_items:
            st.info(
                "No affected, exactly pinned dependencies are available "
                "for automatic remediation."
            )

        elif not st.session_state.uploaded_content:
            st.warning(
                "Original requirements content is unavailable. "
                "Run the dependency scan again."
            )

        else:
            # Build a stable selection key for each dependency.
            dependency_options = {}

            for item in affected_items:
                dependency = item["dependency"]
                package = dependency.get("name", "unknown")
                version = dependency.get("pinned_version", "unknown")
                selection_key = f"{package}=={version}"
                dependency_options[selection_key] = item

            selected_key = st.selectbox(
               "Select dependency",
                options=list(dependency_options.keys()),
                key="remediation_dependency_select",
                on_change=reset_remediation_selection,
           )

            selected_item = dependency_options[selected_key]
            dependency = selected_item["dependency"]
            scan = selected_item["scan"]

            package_name = dependency["name"]
            installed_version = dependency["pinned_version"]
            advisories = scan.get("advisories", [])

            st.markdown("### Selected dependency")
            st.write(f"**Package:** {package_name}")
            st.write(f"**Installed version:** {installed_version}")
            st.write(f"**Scan status:** {scan.get('status', 'unknown')}")

            st.caption(
                f"Python runtime detected: {platform.python_version()}"
            )

            if st.button(
                "Find Safe Upgrade",
                type="primary",
                key="find_safe_upgrade",
            ):
                # In this workflow the original exact pin will be replaced.
                # Passing an empty specifier allows the candidate to differ
                # from the old exact pin.
                recommendation = recommend_safe_upgrade(
                    package_name=package_name,
                    advisories=advisories,
                    installed_version=installed_version,
                    python_version=platform.python_version(),
                    specifier="",
                )

                if recommendation is None:
                    st.session_state.remediation_patch = None
                    st.session_state.remediation_file_path = None
                    st.session_state.remediation_package = None
                    st.session_state.remediation_applied = False
                    st.session_state.remediation_apply_result = None

                    st.warning(
                        "No candidate passed all security, requirement "
                        "and Python compatibility checks."
                    )

                else:
                    recommended_version = recommendation[
                        "recommended_version"
                    ]

                    patch_result = generate_patch(
                        original_content=st.session_state.uploaded_content,
                        package_name=package_name,
                        expected_version=installed_version,
                        recommended_version=recommended_version,
                    )

                    if patch_result.get("status") != "success":
                        st.error(
                            patch_result.get(
                                "error",
                                "Patch preview generation failed.",
                            )
                        )

                    else:
                        # Create a separate staged file.
                        # The original uploaded file and repository file
                        # are never modified by this operation.
                        try:
                            with tempfile.NamedTemporaryFile(
                                mode="w",
                                suffix=".txt",
                                prefix="patchproof_remediation_",
                                encoding="utf-8",
                                newline="",
                                delete=False,
                            ) as staged_file:
                                staged_file.write(
                                    st.session_state.uploaded_content
                                )
                                staged_path = staged_file.name

                            st.session_state.remediation_patch = {
                                "patch": patch_result,
                                "recommendation": recommendation,
                            }
                            st.session_state.remediation_package = package_name
                            st.session_state.remediation_file_path = staged_path
                            st.session_state.remediation_applied = False
                            st.session_state.remediation_apply_result = None

                        except OSError as error:
                            st.error(
                                f"Could not create staged requirements file: {error}"
                            )

            # Display the recommendation and patch preview.
            remediation_data = st.session_state.remediation_patch

            if (
                remediation_data
                and st.session_state.remediation_package == package_name
            ):
                recommendation = remediation_data["recommendation"]
                patch_result = remediation_data["patch"]

                st.divider()
                st.markdown("### Compatibility decision")

                col1, col2, col3 = st.columns(3)

                with col1:
                    st.metric(
                        "Recommended version",
                        recommendation["recommended_version"],
                    )

                with col2:
                    st.metric(
                        "Security status",
                        recommendation["security_status"].upper(),
                    )

                with col3:
                    st.metric(
                        "Python compatibility",
                        recommendation["python_status"].upper(),
                    )

                st.success(
                    "Candidate passed the implemented security, "
                    "requirement and Python compatibility checks."
                )

                st.caption(
                    f"Requires-Python metadata: "
                    f"{recommendation.get('requires_python') or 'Not specified'}"
                )

                st.divider()
                st.markdown("### Proposed patch preview")

                st.write(
                    f"**Change:** {patch_result['package']} "
                    f"{patch_result['old_version']} "
                    f"to {patch_result['new_version']}"
                )

                st.code(
                    patch_result["diff"],
                    language="diff",
                )

                st.info(
                    "This preview changes a separate staged requirements "
                    "file. Your original uploaded content remains unchanged."
                )

                st.markdown("### Human approval")

                st.write(
                    "**Target staged file:** "
                    f"`{st.session_state.remediation_file_path}`"
                )

                approved = st.checkbox(
                    "I have reviewed the proposed diff and approve applying "
                    "this change to the staged requirements file.",
                    key="remediation_approval",
                )

                if st.button(
                    "Apply Approved Patch",
                    type="primary",
                    disabled=not approved or st.session_state.remediation_applied,
                    key="apply_remediation_patch",
                ):
                    apply_result = apply_patch(
                        file_path=st.session_state.remediation_file_path,
                        patch_result=patch_result,
                        approved=True,
                    )

                    st.session_state.remediation_apply_result = apply_result

                    if apply_result.get("status") == "success":
                        st.session_state.remediation_applied = True

                apply_result = st.session_state.remediation_apply_result

                if apply_result:
                    if apply_result.get("status") == "success":
                        st.success(
                            "Approved patch applied successfully. "
                            "The staged file passed the post-write content check."
                        )

                        st.write(
                            "**Backup created:** "
                            f"`{apply_result['backup_path']}`"
                        )

                        st.write(
                            "**Application verification:** "
                            f"{apply_result.get('verified')}"
                        )

                        st.caption(
                            "This confirms that the staged file matches the "
                            "generated patch. It does not independently prove "
                            "that the application or dependency environment "
                            "is secure."
                        )

                    else:
                        st.error(
                            apply_result.get(
                                "error",
                                "Patch application failed.",
                            )
                        )

                st.caption(
                    "For independent security verification, use the "
                    "Verification Center after applying the patch."
                )


# ==========================================================
# 11. VERIFICATION CENTER
# ==========================================================

elif page == "Verification Center":

    def reset_verification_result():
        """Clear stale verification results when inputs change."""
        st.session_state["verification_result"] = None

    page_header(
        "INDEPENDENT POST-REPAIR CHECK",
        "✅ Verification Center",
        "Compare an expected version with a supplied actual version and "
        "perform a fresh OSV check.",
    )

    section_heading(
        "Verify a dependency",
        "Enter the package and version values you want the verification engine to check.",
    )

    # Load the latest successfully applied remediation.
    remediation_data = st.session_state.get("remediation_patch") or {}
    apply_result = st.session_state.get("remediation_apply_result") or {}

    patch_result = remediation_data.get("patch") or {}
    recommendation = remediation_data.get("recommendation") or {}

    applied_package = (
        patch_result.get("package")
        or st.session_state.get("remediation_package")
    )

    applied_version = (
        recommendation.get("recommended_version")
        or patch_result.get("new_version")
    )

    patch_was_applied = (
        apply_result.get("status") == "success"
        and applied_package
        and applied_version
    )

    if st.button(
        "Load Latest Applied Remediation",
        disabled=not patch_was_applied,
        key="load_applied_remediation",
    ):
        st.session_state["verification_result"] = None
        st.session_state["verification_package"] = applied_package
        st.session_state["verification_expected"] = applied_version
        st.session_state["verification_actual"] = applied_version
        st.rerun()

    col1, col2 = st.columns(2)

    with col1:
        package_name = st.text_input(
            "Package name",
            placeholder="requests",
            key="verification_package",
            on_change=reset_verification_result,
        )

    with col2:
        expected_version = st.text_input(
            "Expected version",
            placeholder="2.33.0",
            key="verification_expected",
            on_change=reset_verification_result,
        )

    actual_version = st.text_input(
        "Actual version to verify",
        placeholder="2.33.0",
        key="verification_actual",
        on_change=reset_verification_result,
    )

    st.info(
        "The current verification function checks the actual version you provide "
        "and performs a fresh OSV scan. It does not independently inspect the "
        "installed package in your Python environment."
    )

    if st.button(
        "🛡️ Verify Dependency",
        type="primary",
        key="run_verification",
    ):
        st.session_state["verification_result"] = None

        if (
            not package_name.strip()
            or not expected_version.strip()
            or not actual_version.strip()
        ):
            st.warning("Please complete all three fields.")

        else:
            with st.spinner("Running independent OSV verification..."):
                try:
                    verification = verify_repair(
                        package_name.strip(),
                        expected_version.strip(),
                        actual_version.strip(),
                    )

                    if not isinstance(verification, dict):
                        verification = {
                            "status": "unverified",
                            "error": "Verification engine returned an unexpected result.",
                        }

                    st.session_state["verification_result"] = verification

                except Exception as error:
                    st.session_state["verification_result"] = {
                        "status": "error",
                        "error": str(error),
                    }

    # Display the verification result.
    verification = st.session_state.get("verification_result")

    if verification:

        status_value = str(
            verification.get("status", "unverified")
        ).lower()

        section_heading("Verification Result")

        if status_value == "verified":
            st.success("VERIFICATION RESULT: VERIFIED")

        elif status_value == "failed":
            st.error("VERIFICATION RESULT: FAILED")

        elif status_value == "error":
            st.error("VERIFICATION RESULT: ERROR")

        else:
            st.warning("VERIFICATION RESULT: UNVERIFIED")

        result_package = (
            verification.get("package") or package_name
        )

        result_expected = (
            verification.get("expected_version") or expected_version
        )

        result_actual = (
            verification.get("actual_version")
            or verification.get("version")
            or actual_version
        )

        col1, col2, col3 = st.columns(3)

        with col1:
            st.metric("Package", result_package)

        with col2:
            st.metric("Expected Version", result_expected)

        with col3:
            st.metric("Actual Version", result_actual)

        if verification.get("message"):
            st.info(verification["message"])

        if verification.get("error"):
            st.caption(
                f"Details: {verification['error']}"
            )

        st.caption(
            "A VERIFIED result reflects the checks implemented by the current "
            "verification engine and retrieved OSV evidence. It is not a guarantee "
            "of complete application security."
        )

# ==========================================================
# 12. FOOTER
# ==========================================================

st.markdown(
    """
    <div class="footer">
        <strong>PATCHPROOF AI</strong>
        <br>
        Evidence-driven Python dependency security
        <br><br>
        Built for ATOM Hackathon 2026
    </div>
    """,
    unsafe_allow_html=True,
)
