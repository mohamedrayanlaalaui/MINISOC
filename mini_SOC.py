import inspect
import json
import re
from datetime import datetime, timezone
from html import escape
from pathlib import Path
import xml.etree.ElementTree as ET

import altair as alt
import pandas as pd
import streamlit as st
import win32evtlog
import win32evtlogutil


# ============================================================
# PAGE CONFIGURATION
# ============================================================

st.set_page_config(
    page_title="Mini SOC",
    page_icon="🛡️",
    layout="wide"
)


# ============================================================
# CONSTANTS
# ============================================================

TIME_FORMAT = "%Y-%m-%d %H:%M:%S"

# Small local file that remembers when the user pressed CLEAR.
# The Windows Security log itself is never modified.
STATE_FILE = Path(__file__).with_name("mini_soc_state.json")

EVENT_COLUMNS = [
    "Time",
    "Event ID",
    "Username",
    "Source IP",
    "Status"
]

ALERT_COLUMNS = [
    "Alert ID",
    "Time",
    "Severity",
    "Source IP",
    "Description"
]

EVENT_LABELS = {
    4624: "Successful Logon",
    4625: "Failed Logon",
    4720: "Account Created"
}

# Palette (kept in sync with the CSS variables below)
CYAN = "#22d3ee"
BLUE = "#3b82f6"
RED = "#ef4444"
ORANGE = "#f59e0b"
GREEN = "#22c55e"
TEXT = "#e6f0fa"
MUTED = "#8aa0b8"
GRID = "#1c2d45"
CARD = "#0f1a2b"

EVENT_COLORS = {
    4624: GREEN,
    4625: RED,
    4720: BLUE
}

SEVERITY_COLORS = {
    "High": RED,
    "Medium": ORANGE,
    "Low": CYAN
}

STATUS_COLORS = {
    "Success": "#4ade80",
    "Failed": "#f87171",
    "Created": "#60a5fa"
}


# ============================================================
# COMPATIBILITY HELPERS (Streamlit versions)
# ============================================================

def stretch_kwargs(function):
    """
    Newer Streamlit versions use width="stretch",
    older ones use use_container_width=True.
    """

    parameters = inspect.signature(function).parameters

    if "width" in parameters:
        return {"width": "stretch"}

    return {"use_container_width": True}


BUTTON_STRETCH = stretch_kwargs(st.button)
CHART_STRETCH = stretch_kwargs(st.altair_chart)
BUTTON_HAS_ICON = "icon" in inspect.signature(st.button).parameters
HAS_DIALOG = hasattr(st, "dialog")


# ============================================================
# ICONS (inline SVG, no external dependency)
# ============================================================

ICON_PATHS = {
    "shield": (
        '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>'
        '<path d="M8 12h2l1.5-3 2 6 1.5-3h1"/>'
    ),
    "activity": '<polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/>',
    "bell": (
        '<path d="M18 8a6 6 0 0 0-12 0c0 7-3 9-3 9h18s-3-2-3-9"/>'
        '<path d="M13.73 21a2 2 0 0 1-3.46 0"/>'
    ),
    "x-circle": (
        '<circle cx="12" cy="12" r="10"/>'
        '<line x1="15" y1="9" x2="9" y2="15"/>'
        '<line x1="9" y1="9" x2="15" y2="15"/>'
    ),
    "check-circle": (
        '<path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/>'
        '<polyline points="22 4 12 14.01 9 11.01"/>'
    ),
    "user-plus": (
        '<path d="M16 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/>'
        '<circle cx="8.5" cy="7" r="4"/>'
        '<line x1="20" y1="8" x2="20" y2="14"/>'
        '<line x1="23" y1="11" x2="17" y2="11"/>'
    ),
    "shield-ok": (
        '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>'
        '<polyline points="8.5 12 11 14.5 15.5 9.5"/>'
    ),
    "inbox": (
        '<polyline points="22 12 16 12 14 15 10 15 8 12 2 12"/>'
        '<path d="M5.45 5.11L2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.45-6.89A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11z"/>'
    ),
    "trash": (
        '<polyline points="3 6 5 6 21 6"/>'
        '<path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/>'
        '<path d="M10 11v6M14 11v6M9 6V4a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2"/>'
    )
}


def icon(name, size=20):
    return (
        f'<svg viewBox="0 0 24 24" width="{size}" height="{size}" '
        'fill="none" stroke="currentColor" stroke-width="1.8" '
        'stroke-linecap="round" stroke-linejoin="round">'
        f'{ICON_PATHS[name]}</svg>'
    )


def html(markup):
    """
    Render HTML safely through Markdown: every line is stripped and
    joined so that indentation or blank lines never turn the HTML
    into a Markdown code block.
    """

    st.markdown(
        "".join(line.strip() for line in markup.splitlines()),
        unsafe_allow_html=True
    )


# ============================================================
# SOC THEME
# ============================================================

st.markdown(
    """
    <style>
    @import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Sans:wght@400;500;600&family=IBM+Plex+Mono:wght@400;500&display=swap');

    :root {
        --bg: #070c14;
        --bg2: #0a121e;
        --card: #0f1a2b;
        --card2: #132238;
        --border: #1c2d45;
        --cyan: #22d3ee;
        --blue: #3b82f6;
        --red: #ef4444;
        --orange: #f59e0b;
        --green: #22c55e;
        --text: #e6f0fa;
        --muted: #8aa0b8;
        --mono: 'IBM Plex Mono', 'Consolas', monospace;
    }

    html, body, .stApp, [class*="css"] {
        font-family: 'IBM Plex Sans', 'Segoe UI', system-ui, sans-serif;
    }

    /* Background: deep navy with a faint network grid and a soft glow */
    .stApp {
        color: var(--text);
        background:
            radial-gradient(1100px 480px at 88% -8%, rgba(34,211,238,.10), transparent 60%),
            linear-gradient(rgba(34,211,238,.03) 1px, transparent 1px) 0 0 / 48px 48px,
            linear-gradient(90deg, rgba(34,211,238,.03) 1px, transparent 1px) 0 0 / 48px 48px,
            var(--bg);
    }

    header[data-testid="stHeader"] { background: transparent; }
    #MainMenu, footer { visibility: hidden; }

    .block-container {
        max-width: 1400px;
        padding-top: 1.6rem;
        padding-bottom: 3rem;
    }

    /* ---------- Sidebar ---------- */
    [data-testid="stSidebar"] {
        background: var(--bg2);
        border-right: 1px solid var(--border);
    }

    .side-brand {
        display: flex; align-items: center; gap: 12px;
        padding: 4px 0 2px;
    }
    .side-brand .logo {
        width: 38px; height: 38px; border-radius: 10px;
        display: grid; place-items: center; color: var(--cyan);
        background: rgba(34,211,238,.10);
        border: 1px solid rgba(34,211,238,.35);
    }
    .side-brand .name { font-weight: 600; font-size: 19px; line-height: 1.1; }
    .side-brand .sub { color: var(--muted); font-size: 12px; }

    .side-note {
        color: var(--muted); font-size: 13px; line-height: 1.5;
        border: 1px solid var(--border); border-radius: 10px;
        padding: 10px 12px; background: rgba(15,26,43,.6);
    }
    .side-note b { color: var(--text); font-weight: 500; }

    /* ---------- Buttons ---------- */
    .stButton > button {
        border-radius: 9px;
        border: 1px solid var(--border);
        background: var(--card);
        color: var(--text);
        font-weight: 500;
        transition: border-color .15s, color .15s, background .15s;
    }
    .stButton > button:hover {
        border-color: var(--cyan);
        color: var(--cyan);
        background: rgba(34,211,238,.06);
    }
    .stButton > button:focus-visible {
        outline: 2px solid var(--cyan);
        outline-offset: 2px;
    }
    .stButton > button[kind="primary"],
    .stButton > button[data-testid="stBaseButton-primary"] {
        background: linear-gradient(135deg, rgba(34,211,238,.20), rgba(59,130,246,.18));
        border-color: rgba(34,211,238,.55);
        color: var(--cyan);
    }
    [class*="st-key-clear_"] button:hover {
        border-color: var(--red);
        color: #fca5a5;
        background: rgba(239,68,68,.10);
    }
    .st-key-dlg_confirm button,
    .st-key-dlg_confirm button[data-testid="stBaseButton-primary"] {
        background: rgba(239,68,68,.18);
        border-color: rgba(239,68,68,.7);
        color: #fecaca;
    }
    .st-key-dlg_confirm button:hover {
        background: rgba(239,68,68,.30);
        border-color: var(--red);
        color: #fff;
    }

    /* ---------- Header ---------- */
    .soc-header { display: flex; align-items: center; gap: 18px; flex-wrap: wrap; }
    .brand { display: flex; align-items: center; gap: 14px; }
    .brand-logo {
        width: 48px; height: 48px; border-radius: 12px;
        display: grid; place-items: center; color: var(--cyan);
        background: linear-gradient(135deg, rgba(34,211,238,.18), rgba(59,130,246,.12));
        border: 1px solid rgba(34,211,238,.4);
        box-shadow: 0 0 24px rgba(34,211,238,.16);
    }
    .brand-name { font-size: 27px; font-weight: 600; line-height: 1.1; letter-spacing: .2px; }
    .brand-sub { color: var(--muted); font-size: 13px; }
    .head-meta {
        display: flex; flex-direction: column; gap: 6px; align-items: flex-start;
        padding-left: 18px; border-left: 1px solid var(--border);
    }
    .meta-time { color: var(--muted); font-size: 13px; font-family: var(--mono); }

    .status-pill {
        display: inline-flex; align-items: center; gap: 8px;
        padding: 4px 12px; border-radius: 999px; font-size: 13px; font-weight: 500;
        border: 1px solid; 
    }
    .status-pill.ok { color: #4ade80; background: rgba(34,197,94,.10); border-color: rgba(34,197,94,.4); }
    .status-pill.down { color: #f87171; background: rgba(239,68,68,.10); border-color: rgba(239,68,68,.45); }
    .status-pill .dot { width: 8px; height: 8px; border-radius: 50%; background: currentColor; }
    .status-pill.ok .dot { animation: pulse 2.4s ease-in-out infinite; }
    @keyframes pulse { 0%,100% { opacity: 1; } 50% { opacity: .35; } }
    @media (prefers-reduced-motion: reduce) { .status-pill.ok .dot { animation: none; } }

    .soc-rule {
        height: 1px; margin: 16px 0 22px;
        background: linear-gradient(90deg, var(--cyan), rgba(59,130,246,.35) 35%, transparent 85%);
        opacity: .55;
    }

    /* ---------- Stat cards ---------- */
    .stat-card {
        position: relative; overflow: hidden;
        background: linear-gradient(180deg, var(--card2), var(--card));
        border: 1px solid var(--border);
        border-radius: 12px; padding: 16px 18px 14px;
        min-height: 128px;
    }
    .stat-card::before {
        content: ""; position: absolute; left: 0; right: 0; top: 0; height: 2px;
        background: var(--accent);
        box-shadow: 0 0 14px var(--accent);
    }
    .stat-top { display: flex; justify-content: space-between; align-items: center; gap: 10px; }
    .stat-label { color: var(--muted); font-size: 14px; font-weight: 500; }
    .stat-icon {
        width: 34px; height: 34px; border-radius: 9px; flex: none;
        display: grid; place-items: center; color: var(--accent);
        background: color-mix(in srgb, var(--accent) 14%, transparent);
        border: 1px solid color-mix(in srgb, var(--accent) 35%, transparent);
    }
    .stat-value {
        font-size: 36px; font-weight: 600; line-height: 1.15; margin-top: 10px;
        font-variant-numeric: tabular-nums;
    }
    .stat-sub { color: var(--muted); font-size: 12.5px; margin-top: 2px; }

    /* ---------- Panels & section titles ---------- */
    [data-testid="stVerticalBlockBorderWrapper"] {
        background: rgba(15,26,43,.72);
        border-color: var(--border) !important;
        border-radius: 12px;
    }
    .sec-title { display: flex; align-items: baseline; gap: 12px; margin: 2px 0 8px; }
    .sec-title h3 {
        margin: 0; padding: 0 0 0 10px; font-size: 17px; font-weight: 600;
        border-left: 3px solid var(--cyan); line-height: 1.2;
    }
    .sec-title span { color: var(--muted); font-size: 13px; }

    .page-title h2 { margin: 0; font-size: 22px; font-weight: 600; }
    .page-title p { margin: 2px 0 0; color: var(--muted); font-size: 14px; }

    /* ---------- Alerts ---------- */
    .alert-item {
        border: 1px solid var(--border);
        border-left: 3px solid var(--sev);
        background: linear-gradient(90deg, color-mix(in srgb, var(--sev) 8%, transparent), transparent 55%);
        border-radius: 10px; padding: 10px 14px; margin-bottom: 10px;
    }
    .alert-top { display: flex; flex-wrap: wrap; align-items: center; gap: 8px 16px; }
    .sev-badge {
        color: var(--sev); font-weight: 600; font-size: 12.5px;
        padding: 2px 10px; border-radius: 999px;
        border: 1px solid color-mix(in srgb, var(--sev) 55%, transparent);
        background: color-mix(in srgb, var(--sev) 14%, transparent);
    }
    .alert-id { font-weight: 600; font-family: var(--mono); font-size: 13.5px; }
    .alert-meta { color: var(--muted); font-size: 13px; font-family: var(--mono); }
    .alert-desc { margin-top: 6px; font-size: 14px; color: #cbd8e6; line-height: 1.45; }

    /* ---------- Empty states ---------- */
    .empty {
        display: flex; align-items: center; gap: 14px;
        border: 1px dashed var(--border); border-radius: 10px;
        padding: 16px 18px; color: var(--muted); font-size: 14px;
    }
    .empty .e-icon { color: var(--tone); flex: none; }
    .empty b { color: var(--text); font-weight: 500; display: block; }

    /* ---------- Settings ---------- */
    .kv { display: flex; justify-content: space-between; gap: 18px; padding: 10px 0; border-bottom: 1px solid var(--border); font-size: 14px; }
    .kv:last-child { border-bottom: 0; }
    .kv .k { color: var(--muted); }
    .kv .v { text-align: right; }
    .chip {
        display: inline-block; margin-left: 6px; padding: 1px 9px; border-radius: 6px;
        font-family: var(--mono); font-size: 13px;
        color: var(--cyan); background: rgba(34,211,238,.08); border: 1px solid rgba(34,211,238,.28);
    }

    /* ---------- Streamlit widgets ---------- */
    [data-testid="stAlert"] { border-radius: 10px; }
    [data-testid="stDataFrame"] { border: 1px solid var(--border); border-radius: 10px; overflow: hidden; }

    @media (max-width: 900px) {
        .head-meta { border-left: 0; padding-left: 0; }
        .stat-value { font-size: 30px; }
    }
    </style>
    """,
    unsafe_allow_html=True
)


# ============================================================
# EXTRACT INFORMATION FROM WINDOWS EVENT
# ============================================================

def get_field(message, section, next_section, field):
    """
    Extract a specific field from a Windows Event Log message.
    """

    section_match = re.search(
        rf"{re.escape(section)}\s*(.*?)(?={re.escape(next_section)}|$)",
        message,
        re.IGNORECASE | re.DOTALL
    )

    if not section_match:
        return "Unknown"

    field_match = re.search(
        rf"^\s*{re.escape(field)}:\s*(.*?)\s*$",
        section_match.group(1),
        re.IGNORECASE | re.MULTILINE
    )

    if not field_match:
        return "Unknown"

    value = field_match.group(1).strip()

    if not value or value == "-":
        return "Unknown"

    return value


# ============================================================
# READ WINDOWS SECURITY EVENTS
# ============================================================

def read_windows_events():
    """
    Read real Windows Security Events:
        4624 = Successful Logon
        4625 = Failed Logon
        4720 = User Account Created
    """

    handle = win32evtlog.OpenEventLog(
        "localhost",
        "Security"
    )

    flags = (
        win32evtlog.EVENTLOG_BACKWARDS_READ
        | win32evtlog.EVENTLOG_SEQUENTIAL_READ
    )

    rows = []
    scanned = 0

    try:

        while scanned < 5000:

            batch = win32evtlog.ReadEventLog(
                handle,
                flags,
                0
            )

            if not batch:
                break

            for event in batch:

                scanned += 1

                # Remove Event ID qualifiers
                event_id = event.EventID & 0xFFFF

                # We only monitor 4624, 4625 and 4720
                if event_id not in (4624, 4625, 4720):
                    continue

                try:
                    message = win32evtlogutil.SafeFormatMessage(
                        event,
                        "Security"
                    )
                except Exception:
                    message = ""

                # ------------------------------------------------
                # SUCCESSFUL LOGIN
                # ------------------------------------------------

                if event_id == 4624:

                    username = get_field(
                        message,
                        "New Logon:",
                        "Process Information:",
                        "Account Name"
                    )

                    status = "Success"

                # ------------------------------------------------
                # FAILED LOGIN
                # ------------------------------------------------

                elif event_id == 4625:

                    username = get_field(
                        message,
                        "Account For Which Logon Failed:",
                        "Failure Information:",
                        "Account Name"
                    )

                    status = "Failed"

                # ------------------------------------------------
                # NEW USER ACCOUNT CREATED (4720)
                # ------------------------------------------------

                else:

                    # "New Account:" holds the created account.
                    # (The "Subject:" section is the creator.)
                    username = get_field(
                        message,
                        "New Account:",
                        "Attributes:",
                        "Account Name"
                    )

                    status = "Created"

                # ------------------------------------------------
                # SOURCE IP
                # ------------------------------------------------

                if event_id == 4720:

                    # Account creation events have no source IP
                    source_ip = "N/A"

                else:

                    source_ip = get_field(
                        message,
                        "Network Information:",
                        "Detailed Authentication Information:",
                        "Source Network Address"
                    )

                # ------------------------------------------------
                # SAVE EVENT
                # ------------------------------------------------

                rows.append(
                    {
                        "Time": event.TimeGenerated.strftime(
                            "%Y-%m-%d %H:%M:%S"
                        ),
                        "Event ID": event_id,
                        "Username": username,
                        "Source IP": source_ip,
                        "Status": status
                    }
                )

                if scanned >= 5000:
                    break

    finally:

        win32evtlog.CloseEventLog(handle)

    return pd.DataFrame(
        rows,
        columns=EVENT_COLUMNS
    )


# ============================================================
# DETECTION RULE
# ============================================================

def detect_alerts(events_df):
    """
    Alert Rule 1001:

    If the number of failed login attempts (4625)
    is greater than 3, generate a High severity alert.

    Alert Rule 1002:

    For every new user account created (4720),
    generate a Medium severity alert.
    """

    alerts = []

    if events_df.empty:
        return pd.DataFrame(
            columns=ALERT_COLUMNS
        )

    # Get only failed login events
    failed_logins = events_df[
        events_df["Event ID"] == 4625
    ]

    failed_count = len(failed_logins)

    # --------------------------------------------------------
    # ALERT 1001
    # --------------------------------------------------------

    if failed_count > 3:

        latest_time = failed_logins["Time"].max()

        # Try to find a known IP
        known_ips = failed_logins[
            ~failed_logins["Source IP"].isin(
                [
                    "Unknown",
                    "-",
                    ""
                ]
            )
        ]["Source IP"]

        if not known_ips.empty:
            source_ip = known_ips.iloc[0]
        else:
            source_ip = "Unknown"

        alerts.append(
            {
                "Alert ID": 1001,
                "Time": latest_time,
                "Severity": "High",
                "Source IP": source_ip,
                "Description": (
                    "More than 3 failed login attempts detected. "
                    f"Total failed attempts: {failed_count}"
                )
            }
        )

    # --------------------------------------------------------
    # ALERT 1002 - NEW WINDOWS USER ACCOUNT CREATED
    # --------------------------------------------------------

    account_events = events_df[
        events_df["Event ID"] == 4720
    ]

    # Avoid duplicate alerts for the same event in one refresh
    account_events = account_events.drop_duplicates(
        subset=["Time", "Username"]
    )

    for _, account_event in account_events.iterrows():

        new_username = account_event["Username"]

        if new_username in ("Unknown", "-", ""):
            account_text = "New Windows user account created."
        else:
            account_text = (
                "New Windows user account created: "
                f"{new_username}."
            )

        alerts.append(
            {
                "Alert ID": 1002,
                "Time": account_event["Time"],
                "Severity": "Medium",
                "Source IP": account_event["Source IP"],
                "Description": (
                    f"{account_text} "
                    "Verify whether this account creation "
                    "was authorized."
                )
            }
        )

    return pd.DataFrame(
        alerts,
        columns=ALERT_COLUMNS
    )



# ============================================================
# EXTENDED DETECTION RULES (1003 - 1020)
# ============================================================
#
# The dashboard widgets (statistics, charts, event filters) are built
# around Event IDs 4624, 4625 and 4720 only, so the extra events used
# by the rules below are read into a SEPARATE detection-only table
# (extended_df). It is never shown in the dashboard tables/charts;
# only the alerts produced from it are merged into alerts_df.
#
# Rule ID map (existing rules 1001 and 1002 are unchanged):
#   1003 Successful logon (4624)
#   1004 Failed logon (4625)
#   1005 Repeated failed logons, same account (3-4 in 5 min)
#   1006 Brute force (5+ failed logons, same account, 5 min)
#   1007 Successful logon after multiple failures (same account)
#   1008 Password spraying (failures on many accounts, same source)
#   1009 Successful logon outside working hours
#   1010 Special privileges assigned to new logon (4672)
#   1011 User added to Administrators group (4732)
#   1012 User account deleted (4726)
#   1013 Suspicious privileged group membership change
#   1014 Security audit log cleared (1102)
#   1015 Windows Defender threat detected (1116)
#   1016 Windows Defender real-time protection disabled (5001)
#   1017 New Windows service installed (7045)
#   1018 Suspicious scheduled task created (4698)
#   1019 Multi-account authentication activity from one source
#        ending in a successful logon
#   1020 Account change followed by privileged activity
#
# Detection settings
EXT_SCAN_LIMIT = 10000              # Security records scanned for extras
EXT_SECURITY_IDS = (
    4624, 4625, 4672, 4720, 4726, 4728, 4732, 4756, 4698, 1102
)
EXT_COLUMNS = EVENT_COLUMNS + ["Subject", "Logon Type", "Group", "Detail"]

REPEATED_FAIL_THRESHOLD = 3         # rule 1005
BRUTE_FORCE_THRESHOLD = 5           # rule 1006
BRUTE_FORCE_WINDOW_MIN = 5
SUCCESS_AFTER_FAIL_THRESHOLD = 3    # rule 1007
SUCCESS_AFTER_FAIL_WINDOW_MIN = 10
SPRAY_ACCOUNT_THRESHOLD = 3         # rules 1008 / 1019
SPRAY_WINDOW_MIN = 10
PRIV_FOLLOWUP_WINDOW_MIN = 60       # rule 1020

# Working hours for rule 1009 (24h clock, END is exclusive)
WORKING_HOURS_START = 8
WORKING_HOURS_END = 18
WORKING_DAYS = (0, 1, 2, 3, 4)      # Monday=0 ... Sunday=6

# Interactive-style logon types: 2 interactive, 7 unlock, 10 RDP, 11 cached
HUMAN_LOGON_TYPES = ("2", "7", "10", "11")

UNKNOWN_VALUES = ("Unknown", "-", "", "N/A", None)
LOCAL_SOURCES = ("::1", "127.0.0.1", "::ffff:127.0.0.1", "localhost")
SERVICE_ACCOUNTS = (
    "system", "local service", "network service", "anonymous logon"
)

PRIVILEGED_GROUPS = (
    "administrators", "domain admins", "enterprise admins",
    "schema admins", "account operators", "backup operators",
    "server operators", "print operators", "remote desktop users",
    "group policy creator owners"
)
ADMIN_GROUP_SID = "S-1-5-32-544"

SUSPICIOUS_INDICATORS = (
    "powershell", "cmd.exe", "%comspec%", "wscript", "cscript",
    "mshta", "rundll32", "regsvr32", "bitsadmin", "certutil",
    "-encodedcommand", " -enc ", "http://", "https://",
    "\\temp\\", "\\appdata\\", "\\programdata\\", "\\users\\public\\"
)


def ext_field(message, section, next_section, *fields):
    """
    First usable field (not "-") from a message section.
    Returns "Unknown" when none is found.
    """

    for field in fields:

        value = get_field(message, section, next_section, field)

        if value != "Unknown":
            return value

    return "Unknown"


def is_unknown(value):

    return value is None or str(value).strip() in UNKNOWN_VALUES


def norm(value):
    """Normalized key used to correlate accounts and sources."""

    return str(value).strip().lower()


def is_service_account(name):
    """System/machine/virtual accounts that are not human logons."""

    key = norm(name)

    return (
        is_unknown(name)
        or key in SERVICE_ACCOUNTS
        or key.endswith("$")
        or key.startswith("dwm-")
        or key.startswith("umfd-")
    )


def unknown_mask(series):
    """Boolean mask (safe on empty frames) of unknown values."""

    return series.map(is_unknown).astype(bool)


def service_mask(series):
    """Boolean mask (safe on empty frames) of service/machine accounts."""

    return series.map(is_service_account).astype(bool)


def find_indicators(text):
    """Suspicious keywords found in a command line or path."""

    lowered = f" {str(text).lower()} "

    return [
        word.strip() for word in SUSPICIOUS_INDICATORS
        if word in lowered
    ]


def parse_extended_security_event(event_id, message):
    """
    Turn a Security event message into a row dictionary.
    Missing or malformed fields become "Unknown" (never raises).
    """

    message = message or ""

    row = {
        "Event ID": event_id,
        "Username": "Unknown",
        "Source IP": "N/A",
        "Status": "Info",
        "Subject": "Unknown",
        "Logon Type": "Unknown",
        "Group": "Unknown",
        "Detail": ""
    }

    try:

        if event_id in (4624, 4625):

            if event_id == 4624:

                row["Username"] = get_field(
                    message, "New Logon:",
                    "Process Information:", "Account Name"
                )

                row["Status"] = "Success"

            else:

                row["Username"] = get_field(
                    message, "Account For Which Logon Failed:",
                    "Failure Information:", "Account Name"
                )

                row["Status"] = "Failed"

            row["Source IP"] = get_field(
                message, "Network Information:",
                "Detailed Authentication Information:",
                "Source Network Address"
            )

            match = re.search(
                r"^\s*Logon Type:\s*(\d+)",
                message,
                re.IGNORECASE | re.MULTILINE
            )

            if match:
                row["Logon Type"] = match.group(1)

        elif event_id == 4672:

            row["Username"] = get_field(
                message, "Subject:", "Privileges:", "Account Name"
            )

            row["Detail"] = "Special privileges assigned to new logon"

        elif event_id == 4720:

            row["Username"] = get_field(
                message, "New Account:", "Attributes:", "Account Name"
            )

            row["Subject"] = get_field(
                message, "Subject:", "New Account:", "Account Name"
            )

            row["Status"] = "Created"

        elif event_id == 4726:

            row["Username"] = ext_field(
                message, "Target Account:", "Additional Information:",
                "Account Name", "Security ID"
            )

            row["Subject"] = get_field(
                message, "Subject:", "Target Account:", "Account Name"
            )

            row["Status"] = "Deleted"

        elif event_id in (4728, 4732, 4756):

            row["Username"] = ext_field(
                message, "Member:", "Group:",
                "Account Name", "Security ID"
            )

            row["Subject"] = get_field(
                message, "Subject:", "Member:", "Account Name"
            )

            group_name = get_field(
                message, "Group:", "Additional Information:",
                "Group Name"
            )

            group_sid = get_field(
                message, "Group:", "Additional Information:",
                "Security ID"
            )

            row["Group"] = group_name

            row["Detail"] = group_sid

            row["Status"] = "Group Change"

        elif event_id == 1102:

            row["Username"] = get_field(
                message, "Subject:", "Logon ID:", "Account Name"
            )

            row["Status"] = "Log Cleared"

        elif event_id == 4698:

            row["Subject"] = get_field(
                message, "Subject:", "Task Information:", "Account Name"
            )

            row["Username"] = row["Subject"]

            task_name = get_field(
                message, "Task Information:", "Task Content:",
                "Task Name"
            )

            indicators = find_indicators(message)

            row["Group"] = task_name

            row["Detail"] = ", ".join(sorted(set(indicators)))

            row["Status"] = "Task Created"

    except Exception:

        pass

    return row


def parse_defender_event(xml_text):
    """
    Parse a Defender/Operational event rendered as XML.
    Returns (time_string, event_id, fields_dict) or None.
    """

    try:

        root = ET.fromstring(xml_text)

    except Exception:

        return None

    def local(tag):
        return tag.rsplit("}", 1)[-1]

    event_id = None
    time_text = None
    fields = {}

    for element in root.iter():

        name = local(element.tag)

        if name == "EventID":

            try:
                event_id = int((element.text or "").strip())
            except ValueError:
                return None

        elif name == "TimeCreated":

            time_text = element.attrib.get("SystemTime")

        elif name == "Data":

            key = element.attrib.get("Name")

            if key:
                fields[key] = (element.text or "").strip()

    if event_id is None or not time_text:
        return None

    try:

        # "2026-11-30T10:11:12.1234567Z" (UTC) -> local time string
        moment = datetime.strptime(
            time_text[:19], "%Y-%m-%dT%H:%M:%S"
        ).replace(tzinfo=timezone.utc).astimezone()

        time_string = moment.strftime(TIME_FORMAT)

    except Exception:

        return None

    return time_string, event_id, fields


def read_extended_events():
    """
    Read the extra events needed by the extended rules.

    Returns (DataFrame, errors) where errors maps a log source to the
    reason it could not be read (for example an event channel that is
    missing or not accessible). A source that fails never stops the
    other sources or the rest of the application.
    """

    rows = []
    errors = {}

    # ---------------- Security log (legacy API, same as above) -------

    try:

        handle = win32evtlog.OpenEventLog("localhost", "Security")

        flags = (
            win32evtlog.EVENTLOG_BACKWARDS_READ
            | win32evtlog.EVENTLOG_SEQUENTIAL_READ
        )

        scanned = 0

        try:

            while scanned < EXT_SCAN_LIMIT:

                batch = win32evtlog.ReadEventLog(handle, flags, 0)

                if not batch:
                    break

                for event in batch:

                    scanned += 1

                    event_id = event.EventID & 0xFFFF

                    if event_id not in EXT_SECURITY_IDS:
                        continue

                    try:
                        message = win32evtlogutil.SafeFormatMessage(
                            event, "Security"
                        )
                    except Exception:
                        message = ""

                    row = parse_extended_security_event(
                        event_id, message
                    )

                    row["Time"] = event.TimeGenerated.strftime(
                        TIME_FORMAT
                    )

                    rows.append(row)

                    if scanned >= EXT_SCAN_LIMIT:
                        break

        finally:

            win32evtlog.CloseEventLog(handle)

    except Exception as error:

        errors["Security"] = str(error)

    # ---------------- System log: 7045 new service -------------------

    try:

        handle = win32evtlog.OpenEventLog("localhost", "System")

        flags = (
            win32evtlog.EVENTLOG_BACKWARDS_READ
            | win32evtlog.EVENTLOG_SEQUENTIAL_READ
        )

        scanned = 0

        try:

            while scanned < EXT_SCAN_LIMIT:

                batch = win32evtlog.ReadEventLog(handle, flags, 0)

                if not batch:
                    break

                for event in batch:

                    scanned += 1

                    if (event.EventID & 0xFFFF) != 7045:
                        continue

                    inserts = list(event.StringInserts or [])

                    def insert(index):
                        return (
                            inserts[index]
                            if index < len(inserts) and inserts[index]
                            else "Unknown"
                        )

                    rows.append(
                        {
                            "Time": event.TimeGenerated.strftime(
                                TIME_FORMAT
                            ),
                            "Event ID": 7045,
                            "Username": insert(4),
                            "Source IP": "N/A",
                            "Status": "Service Installed",
                            "Subject": "Unknown",
                            "Logon Type": "Unknown",
                            "Group": insert(0),
                            "Detail": insert(1)
                        }
                    )

                    if scanned >= EXT_SCAN_LIMIT:
                        break

        finally:

            win32evtlog.CloseEventLog(handle)

    except Exception as error:

        errors["System"] = str(error)

    # ---------------- Defender/Operational: 1116 and 5001 ------------

    try:

        if not hasattr(win32evtlog, "EvtQuery"):
            raise RuntimeError(
                "win32evtlog.EvtQuery is not available "
                "(update pywin32)."
            )

        query = win32evtlog.EvtQuery(
            "Microsoft-Windows-Windows Defender/Operational",
            win32evtlog.EvtQueryChannelPath
            | win32evtlog.EvtQueryReverseDirection,
            "*[System[(EventID=1116 or EventID=5001)]]"
        )

        collected = 0

        while collected < 500:

            handles = win32evtlog.EvtNext(query, 100)

            if not handles:
                break

            for event_handle in handles:

                collected += 1

                xml_text = win32evtlog.EvtRender(
                    event_handle,
                    win32evtlog.EvtRenderEventXml
                )

                parsed = parse_defender_event(xml_text)

                if not parsed:
                    continue

                time_string, event_id, fields = parsed

                rows.append(
                    {
                        "Time": time_string,
                        "Event ID": event_id,
                        "Username": fields.get(
                            "Detection User", "Unknown"
                        ) or "Unknown",
                        "Source IP": "N/A",
                        "Status": (
                            "Threat Detected"
                            if event_id == 1116
                            else "Protection Disabled"
                        ),
                        "Subject": "Unknown",
                        "Logon Type": "Unknown",
                        "Group": fields.get(
                            "Threat Name", "Unknown"
                        ) or "Unknown",
                        "Detail": " | ".join(
                            part for part in (
                                fields.get("Severity Name", ""),
                                fields.get("Path", "")
                            ) if part
                        )
                    }
                )

    except Exception as error:

        errors["Defender"] = str(error)

    return pd.DataFrame(rows, columns=EXT_COLUMNS), errors


# ------------------------------------------------------------
# Rule helpers
# ------------------------------------------------------------

def prepare_extended(df):
    """Add a parsed datetime column; drop rows with a bad time."""

    if df is None or df.empty:
        return pd.DataFrame(columns=EXT_COLUMNS + ["dt"])

    data = df.copy()

    for column in EXT_COLUMNS:

        if column not in data.columns:
            data[column] = "Unknown"

    data["dt"] = pd.to_datetime(
        data["Time"],
        format=TIME_FORMAT,
        errors="coerce"
    )

    data = data.dropna(subset=["dt"])

    return data.sort_values("dt", kind="stable").reset_index(drop=True)


def find_bursts(times, threshold, window_minutes):
    """
    Non-overlapping bursts: groups of at least `threshold` consecutive
    timestamps that all fall inside `window_minutes` of the first one.
    `times` must be sorted. Returns a list of (start, end) positions.
    """

    window = pd.Timedelta(minutes=window_minutes)

    bursts = []
    i = 0
    n = len(times)

    while i < n:

        j = i

        while j + 1 < n and times[j + 1] - times[i] <= window:
            j += 1

        if j - i + 1 >= threshold:
            bursts.append((i, j))
            i = j + 1
        else:
            i += 1

    return bursts


def add_alert(alerts, rule_id, when, severity, source_ip, description):

    alerts.append(
        {
            "Alert ID": rule_id,
            "Time": (
                when.strftime(TIME_FORMAT)
                if hasattr(when, "strftime") else str(when)
            ),
            "Severity": severity,
            "Source IP": source_ip if not is_unknown(source_ip) else "Unknown",
            "Description": description
        }
    )


def is_privileged_group(name, sid=""):

    key = norm(name)

    return (
        str(sid).strip() == ADMIN_GROUP_SID
        or key in PRIVILEGED_GROUPS
    )


def is_admin_group(name, sid=""):

    return (
        str(sid).strip() == ADMIN_GROUP_SID
        or norm(name) == "administrators"
    )


def is_off_hours(moment):

    return (
        moment.weekday() not in WORKING_DAYS
        or not (WORKING_HOURS_START <= moment.hour < WORKING_HOURS_END)
    )


# ------------------------------------------------------------
# Detection entry point
# ------------------------------------------------------------

def detect_extended_alerts(extended_df):
    """
    Rules 1003-1020. Existing rules 1001 / 1002 stay in detect_alerts.

    Rules that map to the same underlying detections are merged, and
    events already reported by a stronger correlation rule are not
    reported again by the single-event rule (see `covered`).
    """

    alerts = []

    data = prepare_extended(extended_df)

    if data.empty:
        return pd.DataFrame(columns=ALERT_COLUMNS)

    covered = set()        # row positions already reported by a burst rule
    off_hours_rows = set()

    failed = data[data["Event ID"] == 4625]
    failed = failed[~unknown_mask(failed["Username"])]

    # --------------------------------------------------------
    # 1006 BRUTE FORCE / 1005 REPEATED FAILURES (same account)
    # --------------------------------------------------------

    for account, group in failed.groupby(
        failed["Username"].map(norm)
    ):

        group = group.sort_values("dt")
        times = list(group["dt"])

        # 5+ failures in 5 minutes
        for start, end in find_bursts(
            times, BRUTE_FORCE_THRESHOLD, BRUTE_FORCE_WINDOW_MIN
        ):

            part = group.iloc[start:end + 1]
            covered.update(part.index)

            sources = sorted(
                {s for s in part["Source IP"] if not is_unknown(s)}
            )

            add_alert(
                alerts, 1006, part["dt"].iloc[-1], "High",
                sources[0] if sources else "Unknown",
                f"Brute-force login attempt: {len(part)} failed logins "
                f"for account '{part['Username'].iloc[0]}' within "
                f"{BRUTE_FORCE_WINDOW_MIN} minutes. Source(s): "
                f"{', '.join(sources) if sources else 'Unknown'}."
            )

        # 3-4 failures in 5 minutes that were not part of a brute force
        remaining = group[~group.index.isin(covered)]

        for start, end in find_bursts(
            list(remaining["dt"]),
            REPEATED_FAIL_THRESHOLD,
            BRUTE_FORCE_WINDOW_MIN
        ):

            part = remaining.iloc[start:end + 1]
            covered.update(part.index)

            sources = sorted(
                {s for s in part["Source IP"] if not is_unknown(s)}
            )

            add_alert(
                alerts, 1005, part["dt"].iloc[-1], "Medium",
                sources[0] if sources else "Unknown",
                f"Repeated failed logins: {len(part)} failures for "
                f"account '{part['Username'].iloc[0]}' within "
                f"{BRUTE_FORCE_WINDOW_MIN} minutes."
            )

    # --------------------------------------------------------
    # 1008 PASSWORD SPRAYING (many accounts, one source)
    # --------------------------------------------------------

    sourced = failed[
        ~unknown_mask(failed["Source IP"])
        & ~failed["Source IP"].map(norm).isin(LOCAL_SOURCES)
    ]

    spray_sources = set()

    for source, group in sourced.groupby("Source IP"):

        group = group.sort_values("dt")

        j = 0
        reported_until = None

        for i in range(len(group)):

            if reported_until is not None and group["dt"].iloc[i] <= reported_until:
                continue

            window = group[
                (group["dt"] >= group["dt"].iloc[i])
                & (
                    group["dt"]
                    <= group["dt"].iloc[i]
                    + pd.Timedelta(minutes=SPRAY_WINDOW_MIN)
                )
            ]

            accounts = {norm(a) for a in window["Username"]}

            if len(accounts) >= SPRAY_ACCOUNT_THRESHOLD:

                covered.update(window.index)
                spray_sources.add(source)
                reported_until = window["dt"].iloc[-1]

                add_alert(
                    alerts, 1008, reported_until, "High", source,
                    f"Password spraying suspected: failed logins "
                    f"against {len(accounts)} different accounts "
                    f"from {source} within {SPRAY_WINDOW_MIN} minutes "
                    f"({len(window)} attempts)."
                )

    # --------------------------------------------------------
    # 1007 SUCCESS AFTER MULTIPLE FAILURES (rules 4 and 18)
    # --------------------------------------------------------

    successes = data[
        (data["Event ID"] == 4624)
        & ~service_mask(data["Username"])
    ]

    success_window = pd.Timedelta(minutes=SUCCESS_AFTER_FAIL_WINDOW_MIN)
    reported_success = set()

    for index, success in successes.iterrows():

        key = norm(success["Username"])

        prior = failed[
            (failed["Username"].map(norm).astype(str) == key)
            & (failed["dt"] <= success["dt"])
            & (failed["dt"] >= success["dt"] - success_window)
        ]

        if len(prior) >= SUCCESS_AFTER_FAIL_THRESHOLD:

            marker = (key, str(prior["dt"].max()))

            # one alert per failure run, not one per later logon
            if marker in reported_success:
                continue

            reported_success.add(marker)

            sources = sorted(
                {s for s in prior["Source IP"] if not is_unknown(s)}
            )

            add_alert(
                alerts, 1007, success["dt"], "High",
                success["Source IP"]
                if not is_unknown(success["Source IP"])
                else (sources[0] if sources else "Unknown"),
                f"Successful login for '{success['Username']}' after "
                f"{len(prior)} failed attempts within "
                f"{SUCCESS_AFTER_FAIL_WINDOW_MIN} minutes. "
                "Possible compromised account."
            )

    # --------------------------------------------------------
    # 1019 MULTI-ACCOUNT ACTIVITY FROM ONE SOURCE + SUCCESS
    # --------------------------------------------------------

    auth = data[
        data["Event ID"].isin([4624, 4625])
        & ~unknown_mask(data["Source IP"])
        & ~data["Source IP"].map(norm).isin(LOCAL_SOURCES)
        & ~unknown_mask(data["Username"])
    ]

    for source, group in auth.groupby("Source IP"):

        group = group.sort_values("dt")
        reported_until = None

        for i in range(len(group)):

            start = group["dt"].iloc[i]

            if reported_until is not None and start <= reported_until:
                continue

            window = group[
                (group["dt"] >= start)
                & (
                    group["dt"]
                    <= start + pd.Timedelta(minutes=SPRAY_WINDOW_MIN)
                )
            ]

            failed_accounts = {
                norm(a) for a in
                window[window["Event ID"] == 4625]["Username"]
            }

            # a success that comes after a failure on a probed account
            hit = None

            for _, row in window[window["Event ID"] == 4624].iterrows():

                earlier = window[
                    (window["Event ID"] == 4625)
                    & (window["dt"] <= row["dt"])
                ]

                if (
                    len(failed_accounts) >= SPRAY_ACCOUNT_THRESHOLD
                    and len(earlier) > 0
                    and not is_service_account(row["Username"])
                ):
                    hit = row
                    break

            if hit is not None:

                reported_until = window["dt"].iloc[-1]

                add_alert(
                    alerts, 1019, hit["dt"], "High", source,
                    f"Suspicious authentication from {source}: "
                    f"{len(failed_accounts)} different accounts failed "
                    f"and '{hit['Username']}' then logged in "
                    f"successfully within {SPRAY_WINDOW_MIN} minutes."
                )

    # --------------------------------------------------------
    # 1009 SUCCESSFUL LOGON OUTSIDE WORKING HOURS
    # --------------------------------------------------------

    for index, row in data[data["Event ID"] == 4624].iterrows():

        if (
            str(row["Logon Type"]) in HUMAN_LOGON_TYPES
            and not is_service_account(row["Username"])
            and is_off_hours(row["dt"])
        ):

            off_hours_rows.add(index)

            add_alert(
                alerts, 1009, row["dt"], "Medium", row["Source IP"],
                f"Successful login by '{row['Username']}' outside "
                f"working hours ({WORKING_HOURS_START:02d}:00-"
                f"{WORKING_HOURS_END:02d}:00, Mon-Fri). "
                f"Logon type {row['Logon Type']}."
            )

    # --------------------------------------------------------
    # 1003 / 1004 SINGLE-EVENT LOGON ALERTS
    # (skipped when a stronger rule already reported the event)
    # --------------------------------------------------------

    for index, row in data[data["Event ID"] == 4624].iterrows():

        if (
            index in off_hours_rows
            or str(row["Logon Type"]) not in HUMAN_LOGON_TYPES
            or is_service_account(row["Username"])
        ):
            continue

        add_alert(
            alerts, 1003, row["dt"], "Low", row["Source IP"],
            f"Successful login: '{row['Username']}' "
            f"(logon type {row['Logon Type']})."
        )

    for index, row in data[data["Event ID"] == 4625].iterrows():

        if index in covered:
            continue

        add_alert(
            alerts, 1004, row["dt"], "Low", row["Source IP"],
            f"Failed login attempt for '{row['Username']}'."
        )

    # --------------------------------------------------------
    # 1010 SPECIAL PRIVILEGES ASSIGNED (4672)
    # --------------------------------------------------------

    for _, row in data[data["Event ID"] == 4672].iterrows():

        if is_service_account(row["Username"]):
            continue

        add_alert(
            alerts, 1010, row["dt"], "Low", "N/A",
            f"Special privileges assigned to new logon of "
            f"'{row['Username']}'."
        )

    # --------------------------------------------------------
    # 1011 USER ADDED TO ADMINISTRATORS (4732)
    # 1013 OTHER PRIVILEGED GROUP CHANGES (4728 / 4732 / 4756)
    # --------------------------------------------------------

    group_changes = data[data["Event ID"].isin([4728, 4732, 4756])]

    for _, row in group_changes.iterrows():

        who = (
            f"'{row['Username']}' added by '{row['Subject']}'"
        )

        if row["Event ID"] == 4732 and is_admin_group(
            row["Group"], row["Detail"]
        ):

            add_alert(
                alerts, 1011, row["dt"], "High", "N/A",
                f"User added to the Administrators group: {who}."
            )

        elif is_privileged_group(row["Group"], row["Detail"]):

            add_alert(
                alerts, 1013, row["dt"], "High", "N/A",
                f"Privileged group membership changed "
                f"(Event {row['Event ID']}): {who} to group "
                f"'{row['Group']}'."
            )

    # --------------------------------------------------------
    # 1012 USER ACCOUNT DELETED (4726)
    # --------------------------------------------------------

    for _, row in data[data["Event ID"] == 4726].iterrows():

        add_alert(
            alerts, 1012, row["dt"], "Medium", "N/A",
            f"User account deleted: '{row['Username']}' "
            f"(by '{row['Subject']}'). Verify this was authorized."
        )

    # --------------------------------------------------------
    # 1014 AUDIT LOG CLEARED (1102)
    # --------------------------------------------------------

    for _, row in data[data["Event ID"] == 1102].iterrows():

        add_alert(
            alerts, 1014, row["dt"], "High", "N/A",
            f"Windows Security audit log was cleared by "
            f"'{row['Username']}'."
        )

    # --------------------------------------------------------
    # 1015 DEFENDER THREAT (1116) / 1016 REAL-TIME OFF (5001)
    # --------------------------------------------------------

    for _, row in data[data["Event ID"] == 1116].iterrows():

        add_alert(
            alerts, 1015, row["dt"], "High", "N/A",
            f"Windows Defender detected a threat: {row['Group']}. "
            f"{row['Detail']}".strip()
        )

    for _, row in data[data["Event ID"] == 5001].iterrows():

        add_alert(
            alerts, 1016, row["dt"], "High", "N/A",
            "Windows Defender real-time protection was disabled."
        )

    # --------------------------------------------------------
    # 1017 NEW SERVICE INSTALLED (7045)
    # --------------------------------------------------------

    for _, row in data[data["Event ID"] == 7045].iterrows():

        indicators = find_indicators(row["Detail"])

        add_alert(
            alerts, 1017, row["dt"],
            "High" if indicators else "Medium", "N/A",
            f"New Windows service installed: '{row['Group']}' "
            f"({row['Detail']})."
            + (
                f" Suspicious indicators: {', '.join(indicators)}."
                if indicators else ""
            )
        )

    # --------------------------------------------------------
    # 1018 SUSPICIOUS SCHEDULED TASK (4698)
    # Only tasks with suspicious indicators are reported.
    # --------------------------------------------------------

    for _, row in data[data["Event ID"] == 4698].iterrows():

        if is_unknown(row["Detail"]):
            continue

        add_alert(
            alerts, 1018, row["dt"], "High", "N/A",
            f"Suspicious scheduled task '{row['Group']}' created by "
            f"'{row['Subject']}'. Indicators: {row['Detail']}."
        )

    # --------------------------------------------------------
    # 1020 ACCOUNT CHANGE FOLLOWED BY PRIVILEGED ACTIVITY
    # Change = 4720 account created, or added to a privileged group.
    # Activity = 4672 / 4698 / 1102 by that same account within window.
    # --------------------------------------------------------

    changes = data[
        (data["Event ID"] == 4720)
        | (
            data["Event ID"].isin([4728, 4732, 4756])
            & data.apply(
                lambda r: is_privileged_group(r["Group"], r["Detail"]),
                axis=1
            )
        )
    ]

    activity = data[data["Event ID"].isin([4672, 4698, 1102])]

    follow_window = pd.Timedelta(minutes=PRIV_FOLLOWUP_WINDOW_MIN)
    reported_followup = set()

    for _, change in changes.iterrows():

        if is_unknown(change["Username"]):
            continue

        account = norm(change["Username"])

        later = activity[
            (activity["Username"].map(norm) == account)
            & (activity["dt"] > change["dt"])
            & (activity["dt"] <= change["dt"] + follow_window)
        ]

        if later.empty:
            continue

        marker = (account, str(change["dt"]))

        if marker in reported_followup:
            continue

        reported_followup.add(marker)

        first = later.iloc[0]

        add_alert(
            alerts, 1020, first["dt"], "High", "N/A",
            f"Account '{change['Username']}' was changed "
            f"(Event {change['Event ID']}) and then used privileged "
            f"activity (Event {first['Event ID']}) within "
            f"{PRIV_FOLLOWUP_WINDOW_MIN} minutes."
        )

    return pd.DataFrame(alerts, columns=ALERT_COLUMNS)



# ============================================================
# CLEAR STATE (persistent "clear point")
# ============================================================
#
# The application reads the Windows Security log directly, and
# that log must never be erased by Mini SOC. CLEAR therefore
# records the current time; events generated up to that moment
# are hidden from every table, chart, statistic and alert.
# The marker is stored in a small JSON file so it survives a
# restart of the application.

def load_state():

    try:

        return json.loads(
            STATE_FILE.read_text(encoding="utf-8")
        )

    except Exception:

        return {}


def save_state(state):

    try:

        STATE_FILE.write_text(
            json.dumps(state, indent=2),
            encoding="utf-8"
        )

        return True

    except Exception:

        return False


def perform_clear():
    """
    Hide all existing events and alerts and reset statistics.
    """

    cleared_at = datetime.now().strftime(TIME_FORMAT)

    state = load_state()
    state["cleared_at"] = cleared_at
    state["clear_count"] = int(state.get("clear_count", 0)) + 1

    saved = save_state(state)

    st.session_state.cleared_at = cleared_at
    st.session_state.flash = (
        f"Data cleared at {cleared_at}. Events, alerts and "
        "statistics have been reset."
        + (
            ""
            if saved
            else " The clear point could not be saved to disk and "
                 "will be lost when the application restarts."
        )
    )


def apply_clear_point(df):
    """
    Keep only events generated after the last CLEAR.
    """

    cleared_at = st.session_state.get("cleared_at")

    if not cleared_at or df.empty:
        return df

    # "%Y-%m-%d %H:%M:%S" strings sort chronologically
    return df[df["Time"] > cleared_at].reset_index(drop=True)


def clear_form():
    """
    Confirmation content (shown in a dialog, or inline on
    Streamlit versions without st.dialog).
    """

    html(
        f"""
        <div class="alert-item" style="--sev:{RED}">
            <div class="alert-top"><span class="sev-badge">Warning</span></div>
            <div class="alert-desc">
                This operation will remove the security events and alerts
                currently stored in Mini SOC and reset every statistic,
                chart and table. Only events generated after this moment
                will be displayed.
            </div>
        </div>
        """
    )

    st.caption(
        "Your Windows Security log is not modified. Mini SOC only "
        "records a clear point and ignores older events."
    )

    left, right = st.columns(2)

    with left:

        if st.button(
            "Cancel",
            key="dlg_cancel",
            **BUTTON_STRETCH
        ):

            st.session_state.confirm_clear = False
            st.rerun()

    with right:

        if st.button(
            "Confirm Clear",
            key="dlg_confirm",
            type="primary",
            **BUTTON_STRETCH
        ):

            perform_clear()
            st.session_state.confirm_clear = False
            st.rerun()


if HAS_DIALOG:

    @st.dialog("Clear all data?")
    def clear_dialog():
        clear_form()


def clear_button(key):

    kwargs = {"icon": ":material/delete:"} if BUTTON_HAS_ICON else {}

    if st.button(
        "Clear",
        key=key,
        help="Delete the stored events and alerts",
        **BUTTON_STRETCH,
        **kwargs
    ):

        if HAS_DIALOG:
            clear_dialog()
        else:
            st.session_state.confirm_clear = True
            st.rerun()


# ============================================================
# NAVIGATION
# ============================================================

PAGES = [
    "Dashboard",
    "Security Events",
    "Alerts",
    "Settings"
]

PAGE_ICONS = {
    "Dashboard": ":material/dashboard:",
    "Security Events": ":material/receipt_long:",
    "Alerts": ":material/notifications_active:",
    "Settings": ":material/settings:"
}


if "page" not in st.session_state:
    st.session_state.page = "Dashboard"

if "cleared_at" not in st.session_state:
    st.session_state.cleared_at = load_state().get("cleared_at")

if "confirm_clear" not in st.session_state:
    st.session_state.confirm_clear = False


# ============================================================
# SIDEBAR
# ============================================================

with st.sidebar:

    html(
        f"""
        <div class="side-brand">
            <div class="logo">{icon("shield", 22)}</div>
            <div>
                <div class="name">Mini SOC</div>
                <div class="sub">Security Operations Center</div>
            </div>
        </div>
        """
    )

    st.divider()

    for name in PAGES:

        nav_kwargs = (
            {"icon": PAGE_ICONS[name]} if BUTTON_HAS_ICON else {}
        )

        if st.button(
            name,
            key=f"nav_{name}",
            type=(
                "primary"
                if st.session_state.page == name
                else "secondary"
            ),
            **BUTTON_STRETCH,
            **nav_kwargs
        ):

            st.session_state.page = name
            st.rerun()

    st.divider()

    html(
        """
        <div class="side-note">
            <b>Data source</b><br>Windows Security Log<br>
            Event IDs 4624, 4625, 4720
        </div>
        """
    )


# ============================================================
# READ WINDOWS EVENTS
# ============================================================

try:

    raw_events_df = read_windows_events()

    error_message = None

except Exception as error:

    raw_events_df = pd.DataFrame(
        columns=EVENT_COLUMNS
    )

    error_message = str(error)


# Extra events used only by the extended detection rules (never displayed)
try:

    raw_extended_df, extended_errors = read_extended_events()

except Exception as error:

    raw_extended_df = pd.DataFrame(columns=EXT_COLUMNS)

    extended_errors = {"Extended": str(error)}


# Events recorded before the last CLEAR are hidden
events_df = apply_clear_point(raw_events_df)

extended_df = apply_clear_point(raw_extended_df)

hidden_count = len(raw_events_df) - len(events_df)

# Events are re-read on every run, so this is the real refresh time
last_refresh = datetime.now().strftime(TIME_FORMAT)


# ============================================================
# GENERATE ALERTS
# ============================================================

alerts_df = detect_alerts(
    events_df
)

# Extended rules 1003-1020 (additional alerts, same alert format)
try:

    extended_alerts_df = detect_extended_alerts(extended_df)

except Exception:

    extended_alerts_df = pd.DataFrame(columns=ALERT_COLUMNS)

if not extended_alerts_df.empty:

    alerts_df = (
        extended_alerts_df
        if alerts_df.empty
        else pd.concat(
            [alerts_df, extended_alerts_df],
            ignore_index=True
        )
    )


# ============================================================
# UI COMPONENTS
# ============================================================

def section_title(title, subtitle=""):

    sub = f"<span>{escape(subtitle)}</span>" if subtitle else ""

    html(
        f'<div class="sec-title"><h3>{escape(title)}</h3>{sub}</div>'
    )


def stat_card(label, value, sub, icon_name, accent):
    """
    Render a statistic card. Values are escaped before insertion.
    """

    html(
        f"""
        <div class="stat-card" style="--accent:{accent}">
            <div class="stat-top">
                <span class="stat-label">{escape(str(label))}</span>
                <span class="stat-icon">{icon(icon_name, 18)}</span>
            </div>
            <div class="stat-value">{escape(str(value))}</div>
            <div class="stat-sub">{escape(str(sub))}</div>
        </div>
        """
    )


def empty_state(title, text, tone=GREEN, icon_name="shield-ok"):

    html(
        f"""
        <div class="empty" style="--tone:{tone}">
            <span class="e-icon">{icon(icon_name, 28)}</span>
            <div><b>{escape(title)}</b>{escape(text)}</div>
        </div>
        """
    )


def page_title(title, subtitle, clear_key=None):

    left, right = st.columns([6, 1])

    with left:

        html(
            f"""
            <div class="page-title">
                <h2>{escape(title)}</h2>
                <p>{escape(subtitle)}</p>
            </div>
            """
        )

    with right:

        if clear_key:
            clear_button(clear_key)


def alert_cards(df, limit=None):

    if df.empty:

        empty_state(
            "No security alerts detected",
            "Detection rules are active and nothing suspicious "
            "has been found."
        )

        return

    data = df.sort_values(
        "Time",
        ascending=False
    )

    if limit:
        data = data.head(limit)

    cards = []

    for _, alert in data.iterrows():

        severity = str(alert["Severity"])
        color = SEVERITY_COLORS.get(severity, CYAN)

        cards.append(
            f'<div class="alert-item" style="--sev:{color}">'
            '<div class="alert-top">'
            f'<span class="sev-badge">{escape(severity)}</span>'
            f'<span class="alert-id">Alert #{escape(str(alert["Alert ID"]))}</span>'
            f'<span class="alert-meta">{escape(str(alert["Time"]))}</span>'
            f'<span class="alert-meta">Source IP {escape(str(alert["Source IP"]))}</span>'
            '</div>'
            f'<div class="alert-desc">{escape(str(alert["Description"]))}</div>'
            '</div>'
        )

    html("".join(cards))


def color_cells(value):

    color = STATUS_COLORS.get(value) or {
        "High": RED,
        "Medium": ORANGE,
        "Low": CYAN
    }.get(value)

    if color:
        return f"color: {color}; font-weight: 600"

    return ""


def show_table(data):
    """
    Dark, color-coded table (Status / Severity are highlighted).
    """

    if data.empty:

        empty_state(
            "No data to display",
            "New events will appear here after the next refresh.",
            tone=CYAN,
            icon_name="inbox"
        )

        return

    column_config = {}

    if "Event ID" in data.columns:
        column_config["Event ID"] = st.column_config.NumberColumn(
            "Event ID",
            format="%d"
        )

    if "Alert ID" in data.columns:
        column_config["Alert ID"] = st.column_config.NumberColumn(
            "Alert ID",
            format="%d"
        )

    styled = data

    try:

        styler = data.style
        apply_map = getattr(styler, "map", None) or styler.applymap

        styled = apply_map(
            color_cells,
            subset=[
                column
                for column in ("Status", "Severity")
                if column in data.columns
            ]
        )

    except Exception:

        styled = data

    try:

        st.dataframe(
            styled,
            width="stretch",
            hide_index=True,
            column_config=column_config
        )

    except Exception:

        st.dataframe(
            styled,
            use_container_width=True,
            hide_index=True,
            column_config=column_config
        )


# ============================================================
# CHARTS
# ============================================================

def finish_chart(chart, height):
    """
    Apply the SOC theme to an Altair chart.
    """

    return (
        chart
        .properties(height=height, background="transparent")
        .configure_view(strokeWidth=0)
        .configure_axis(
            labelColor=MUTED,
            titleColor=MUTED,
            gridColor=GRID,
            domainColor=GRID,
            tickColor=GRID,
            labelFont="IBM Plex Sans",
            gridOpacity=0.7
        )
        .configure_legend(
            labelColor=MUTED,
            titleColor=MUTED,
            orient="bottom",
            labelFontSize=12,
            symbolType="circle"
        )
    )


def draw_chart(chart, height):

    st.altair_chart(
        finish_chart(chart, height),
        theme=None,
        **CHART_STRETCH
    )


def events_by_id_chart(df):

    ids = list(EVENT_LABELS)

    counts = (
        df["Event ID"]
        .value_counts()
        .reindex(ids, fill_value=0)
    )

    data = pd.DataFrame(
        {
            "event_id": [str(i) for i in ids],
            "event": [EVENT_LABELS[i] for i in ids],
            "count": counts.values
        }
    )

    scale = alt.Scale(
        domain=[EVENT_LABELS[i] for i in ids],
        range=[EVENT_COLORS[i] for i in ids]
    )

    base = alt.Chart(data).encode(
        x=alt.X(
            "event_id:N",
            title=None,
            axis=alt.Axis(labelAngle=0)
        ),
        y=alt.Y(
            "count:Q",
            title=None,
            axis=alt.Axis(tickMinStep=1)
        )
    )

    bars = base.mark_bar(
        cornerRadiusTopLeft=4,
        cornerRadiusTopRight=4,
        size=46
    ).encode(
        color=alt.Color(
            "event:N",
            scale=scale,
            legend=alt.Legend(title=None)
        ),
        tooltip=[
            alt.Tooltip("event_id:N", title="Event ID"),
            alt.Tooltip("event:N", title="Type"),
            alt.Tooltip("count:Q", title="Events")
        ]
    )

    labels = base.mark_text(
        dy=-8,
        color=TEXT,
        fontWeight=600
    ).encode(text="count:Q")

    return bars + labels


def timeline_chart(df):

    data = df.copy()

    data["dt"] = pd.to_datetime(
        data["Time"],
        errors="coerce"
    )

    data = data.dropna(subset=["dt"])

    if data.empty:
        return None

    start = data["dt"].min()
    end = data["dt"].max()
    span = end - start

    # Pick a bucket size that gives a readable curve
    if span <= pd.Timedelta(hours=6):
        freq, label_format = "5min", "%H:%M"
    elif span <= pd.Timedelta(days=2):
        freq, label_format = "60min", "%d %b %H:%M"
    else:
        freq, label_format = "1D", "%d %b"

    data["bucket"] = data["dt"].dt.floor(freq)

    grid = (
        data
        .groupby(["bucket", "Event ID"])
        .size()
        .unstack(fill_value=0)
    )

    full_range = pd.date_range(
        start.floor(freq),
        end.floor(freq),
        freq=freq
    )

    grid = grid.reindex(
        full_range,
        fill_value=0
    )

    grid.index.name = "bucket"

    long = (
        grid
        .reset_index()
        .melt(
            id_vars="bucket",
            var_name="event_id",
            value_name="count"
        )
    )

    long["event"] = long["event_id"].map(EVENT_LABELS)

    scale = alt.Scale(
        domain=[EVENT_LABELS[i] for i in EVENT_LABELS],
        range=[EVENT_COLORS[i] for i in EVENT_LABELS]
    )

    return alt.Chart(long).mark_line(
        point=alt.OverlayMarkDef(size=45, filled=True),
        strokeWidth=2.2,
        interpolate="monotone"
    ).encode(
        x=alt.X(
            "bucket:T",
            title=None,
            axis=alt.Axis(format=label_format, labelAngle=0)
        ),
        y=alt.Y(
            "count:Q",
            title=None,
            axis=alt.Axis(tickMinStep=1)
        ),
        color=alt.Color(
            "event:N",
            scale=scale,
            legend=alt.Legend(title=None)
        ),
        tooltip=[
            alt.Tooltip("bucket:T", title="Time", format="%Y-%m-%d %H:%M"),
            alt.Tooltip("event:N", title="Type"),
            alt.Tooltip("count:Q", title="Events")
        ]
    )


def severity_chart(df):

    order = ["High", "Medium", "Low"]

    counts = (
        df["Severity"]
        .value_counts()
        .reindex(order, fill_value=0)
    )

    data = pd.DataFrame(
        {
            "severity": order,
            "count": counts.values
        }
    )

    data = data[data["count"] > 0]

    return alt.Chart(data).mark_arc(
        innerRadius=58,
        outerRadius=96,
        stroke=CARD,
        strokeWidth=3
    ).encode(
        theta=alt.Theta("count:Q"),
        color=alt.Color(
            "severity:N",
            scale=alt.Scale(
                domain=order,
                range=[SEVERITY_COLORS[s] for s in order]
            ),
            legend=alt.Legend(title=None)
        ),
        tooltip=[
            alt.Tooltip("severity:N", title="Severity"),
            alt.Tooltip("count:Q", title="Alerts")
        ]
    )


# ============================================================
# HEADER
# ============================================================

if error_message:

    status_html = (
        '<span class="status-pill down"><i class="dot"></i>'
        'Monitoring interrupted</span>'
    )

else:

    status_html = (
        '<span class="status-pill ok"><i class="dot"></i>'
        'Monitoring active</span>'
    )


try:

    head_columns = st.columns(
        [6, 1, 1],
        vertical_alignment="center"
    )

except TypeError:

    head_columns = st.columns([6, 1, 1])


with head_columns[0]:

    html(
        f"""
        <div class="soc-header">
            <div class="brand">
                <div class="brand-logo">{icon("shield", 26)}</div>
                <div>
                    <div class="brand-name">Mini SOC</div>
                    <div class="brand-sub">Windows Security Monitoring</div>
                </div>
            </div>
            <div class="head-meta">
                {status_html}
                <span class="meta-time">Last refresh {escape(last_refresh)}</span>
            </div>
        </div>
        """
    )


with head_columns[1]:

    refresh_kwargs = (
        {"icon": ":material/refresh:"} if BUTTON_HAS_ICON else {}
    )

    # Any click reruns the script, which re-reads the Security log
    st.button(
        "Refresh",
        key="refresh",
        type="primary",
        **BUTTON_STRETCH,
        **refresh_kwargs
    )


with head_columns[2]:

    if st.session_state.page == "Dashboard":
        clear_button("clear_dash")


html('<div class="soc-rule"></div>')


# ============================================================
# MESSAGES
# ============================================================

flash = st.session_state.pop("flash", None)

if flash:
    st.success(flash, icon="✅")

# Inline confirmation for Streamlit versions without st.dialog
if st.session_state.confirm_clear and not HAS_DIALOG:

    with st.container(border=True):
        clear_form()

if error_message:

    st.error(
        "Could not read Windows Security events. "
        "Run VS Code as Administrator and press Refresh."
    )

    with st.expander(
        "Technical details"
    ):

        st.code(
            error_message
        )


# ============================================================
# CURRENT PAGE
# ============================================================

page = st.session_state.page


# ============================================================
# DASHBOARD
# ============================================================

if page == "Dashboard":

    total = len(events_df)

    failed = int((events_df["Event ID"] == 4625).sum())
    success = int((events_df["Event ID"] == 4624).sum())
    created = int((events_df["Event ID"] == 4720).sum())
    alert_count = len(alerts_df)

    def value(number):
        return "--" if error_message else f"{number:,}"

    # --------------------------------------------------------
    # STATISTICS
    # --------------------------------------------------------

    columns = st.columns(5)

    cards = [
        ("Total Security Events", total, "Event IDs 4624, 4625, 4720", "activity", CYAN),
        ("Total Security Alerts", alert_count, "Rules 1001 and 1002", "bell", ORANGE),
        ("Failed Login Attempts", failed, "Event ID 4625", "x-circle", RED),
        ("Successful Logins", success, "Event ID 4624", "check-circle", GREEN),
        ("New User Accounts", created, "Event ID 4720", "user-plus", BLUE)
    ]

    for column, (label, number, sub, icon_name, accent) in zip(columns, cards):

        with column:
            stat_card(label, value(number), sub, icon_name, accent)

    if hidden_count and not error_message:

        st.caption(
            f"{hidden_count:,} older event(s) hidden since the last "
            f"clear ({st.session_state.cleared_at})."
        )

    st.write("")

    # --------------------------------------------------------
    # CHARTS: TIMELINE + EVENTS BY ID
    # --------------------------------------------------------

    left, right = st.columns([3, 2])

    with left:

        with st.container(border=True):

            section_title(
                "Security events over time",
                "Events per time bucket"
            )

            timeline = (
                timeline_chart(events_df)
                if not events_df.empty
                else None
            )

            if timeline is None:

                empty_state(
                    "No events to plot",
                    "The timeline appears once matching events are loaded.",
                    tone=CYAN,
                    icon_name="inbox"
                )

            else:

                draw_chart(timeline, 300)

    with right:

        with st.container(border=True):

            section_title(
                "Events by Event ID",
                "4624, 4625 and 4720"
            )

            if events_df.empty:

                empty_state(
                    "No events to plot",
                    "Counts appear once matching events are loaded.",
                    tone=CYAN,
                    icon_name="inbox"
                )

            else:

                draw_chart(events_by_id_chart(events_df), 300)

    st.write("")

    # --------------------------------------------------------
    # RECENT ALERTS + SEVERITY
    # --------------------------------------------------------

    left, right = st.columns([3, 2])

    with left:

        with st.container(border=True):

            section_title(
                "Recent Security Alerts",
                f"{alert_count} detected"
            )

            alert_cards(alerts_df, limit=5)

    with right:

        with st.container(border=True):

            section_title(
                "Alerts by severity",
                f"{alert_count} total"
            )

            if alerts_df.empty:

                empty_state(
                    "Nothing to classify",
                    "Severity levels appear when an alert is raised."
                )

            else:

                draw_chart(severity_chart(alerts_df), 250)

    st.write("")

    # --------------------------------------------------------
    # RECENT SECURITY EVENTS
    # --------------------------------------------------------

    with st.container(border=True):

        section_title(
            "Recent Security Events",
            "10 most recent"
        )

        show_table(
            events_df.head(10)
        )


# ============================================================
# SECURITY EVENTS PAGE
# ============================================================

elif page == "Security Events":

    page_title(
        "Windows Security Events",
        "Recent Event IDs 4624, 4625 and 4720.",
        clear_key="clear_events"
    )

    st.write("")

    f1, f2 = st.columns(2)

    with f1:

        selected_ids = st.multiselect(
            "Event ID",
            options=list(EVENT_LABELS),
            default=list(EVENT_LABELS),
            format_func=lambda i: f"{i} - {EVENT_LABELS[i]}"
        )

    with f2:

        selected_status = st.multiselect(
            "Status",
            options=["Success", "Failed", "Created"],
            default=["Success", "Failed", "Created"]
        )

    filtered = events_df[
        events_df["Event ID"].isin(selected_ids)
        & events_df["Status"].isin(selected_status)
    ]

    st.caption(
        f"Showing {len(filtered):,} of {len(events_df):,} events."
    )

    show_table(filtered)


# ============================================================
# ALERTS PAGE
# ============================================================

elif page == "Alerts":

    page_title(
        "Security Alerts",
        "Alerts raised by the detection rules.",
        clear_key="clear_alerts"
    )

    st.write("")

    if alerts_df.empty:

        alert_cards(alerts_df)

    else:

        st.warning(
            f"{len(alerts_df)} "
            f"security alert(s) detected."
        )

        alert_cards(alerts_df)

        with st.expander("Table view"):
            show_table(alerts_df)


# ============================================================
# SETTINGS PAGE
# ============================================================

elif page == "Settings":

    page_title(
        "Settings",
        "Monitoring scope and detection rules."
    )

    st.write("")

    left, right = st.columns(2)

    with left:

        with st.container(border=True):

            section_title("Monitoring")

            html(
                """
                <div class="kv"><span class="k">Data source</span>
                    <span class="v">Windows Security Event Log</span></div>
                <div class="kv"><span class="k">Event IDs monitored</span>
                    <span class="v"><span class="chip">4624</span><span class="chip">4625</span><span class="chip">4720</span></span></div>
                <div class="kv"><span class="k">Maximum records scanned per refresh</span>
                    <span class="v">5000</span></div>
                """
            )

            st.caption(
                "The dashboard reads existing Windows "
                "events and does not generate attacks."
            )

    with right:

        with st.container(border=True):

            section_title("Detection rules")

            html(
                f"""
                <div class="alert-item" style="--sev:{RED}">
                    <div class="alert-top">
                        <span class="sev-badge">High</span>
                        <span class="alert-id">Rule 1001</span>
                    </div>
                    <div class="alert-desc">More than 3 failed logins</div>
                </div>
                <div class="alert-item" style="--sev:{ORANGE}">
                    <div class="alert-top">
                        <span class="sev-badge">Medium</span>
                        <span class="alert-id">Rule 1002</span>
                    </div>
                    <div class="alert-desc">New Windows user account created (Event ID 4720)</div>
                </div>
                """
            )

    st.write("")

    with st.container(border=True):

        section_title("Stored data")

        cleared_at = st.session_state.cleared_at or "Never"

        html(
            f"""
            <div class="kv"><span class="k">Last clear</span>
                <span class="v">{escape(str(cleared_at))}</span></div>
            <div class="kv"><span class="k">Events hidden by the last clear</span>
                <span class="v">{hidden_count:,}</span></div>
            """
        )

        st.caption(
            "CLEAR never modifies the Windows Security log. It hides "
            "older events in Mini SOC only."
        )
