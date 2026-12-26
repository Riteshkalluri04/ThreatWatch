import os
import re
import json
from datetime import datetime, timedelta
from bisect import bisect_left, bisect_right

import pandas as pd
import streamlit as st
from streamlit_autorefresh import st_autorefresh


# =========================================================
# THREATWATCH SOC v4.1 - IMPROVED DASHBOARD
# =========================================================

st.set_page_config(
    page_title="ThreatWatch | SOC",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st_autorefresh(interval=10_000, key="threatwatch_auto_refresh")

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LOG_DIR = os.path.join(BASE_DIR, "logs")
REPORT_DIR = os.path.join(BASE_DIR, "reports")

HEARTBEAT_FILE = os.path.join(LOG_DIR, "collector_heartbeat.json")
LIVE_JSONL_FILE = os.path.join(LOG_DIR, "live_security_events.jsonl")

os.makedirs(LOG_DIR, exist_ok=True)
os.makedirs(REPORT_DIR, exist_ok=True)

# ======================= STYLE =============================

st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&family=Orbitron:wght@500;600;700&display=swap');

:root {
    --bg: #070b14;
    --panel: rgba(16, 24, 40, 0.78);
    --border: rgba(86, 156, 255, 0.20);
    --border-strong: rgba(86, 156, 255, 0.38);
    --text: #eef5ff;
    --muted: #9aafca;
    --cyan: #4fd1ff;
    --green: #34d399;
    --red: #fb7185;
    --orange: #fb923c;
    --purple: #a78bfa;
}
.stApp {
    background:
        radial-gradient(ellipse 80% 50% at 10% -10%, rgba(56,120,220,.18), transparent 55%),
        radial-gradient(ellipse 60% 40% at 90% 10%, rgba(124,58,237,.12), transparent 50%),
        #070b14;
    color: var(--text);
    font-family: Inter, system-ui, sans-serif;
}
.block-container {max-width:1600px;padding-top:1.3rem;padding-bottom:3rem;}
[data-testid="stSidebar"] {
    background:linear-gradient(180deg,#0a1220 0%,#0c1525 100%);
    border-right:1px solid var(--border);
}
h1,h2,h3,h4 {color:var(--text)!important;letter-spacing:-.025em;}
p,label,.stCaption,.stMarkdown {color:var(--muted);}
[data-testid="stMetric"] {
    background:linear-gradient(145deg,rgba(22,36,58,.88),rgba(14,24,42,.94));
    border:1px solid var(--border);border-radius:15px;padding:15px 17px;
    min-height:100px;box-shadow:0 5px 22px rgba(0,0,0,.22);
}
[data-testid="stMetric"]:hover {border-color:var(--border-strong);}
[data-testid="stMetricLabel"] {color:#a8bdd8!important;font-size:.82rem!important;}
[data-testid="stMetricValue"] {color:#f0f7ff!important;font-weight:700!important;font-size:1.45rem!important;}
.panel {
    background:var(--panel);border:1px solid var(--border);border-radius:17px;
    padding:20px 22px;margin:10px 0 18px 0;
}
.section-intro {color:var(--muted);font-size:.94rem;margin:0 0 18px 0;line-height:1.5;}
.main-title {
    font-family:Orbitron,Inter,sans-serif;font-weight:700;letter-spacing:.035em;
    background:linear-gradient(90deg,#eef5ff,#4fd1ff);
    -webkit-background-clip:text;-webkit-text-fill-color:transparent;
}
.status-chip {
    display:inline-flex;align-items:center;gap:6px;border:1px solid var(--border);
    background:rgba(20,32,52,.8);border-radius:999px;padding:7px 13px;
    font-size:.77rem;font-weight:600;
}
.green {color:var(--green);font-weight:700;}
.red {color:var(--red);font-weight:700;}
.blue {color:var(--cyan);font-weight:700;}
.orange {color:var(--orange);font-weight:700;}
.muted {color:var(--muted);font-size:12px;}
div.stButton>button,div.stDownloadButton>button {
    background:linear-gradient(135deg,#1a3a5c,#16324e);color:#f0f7ff;
    border:1px solid rgba(79,209,255,.25);border-radius:11px;
    min-height:2.5rem;font-weight:600;
}
div.stButton>button:hover,div.stDownloadButton>button:hover {
    border-color:var(--cyan);color:white;
}
[data-testid="stDataFrame"],[data-testid="stTable"] {
    border:1px solid var(--border);border-radius:12px;overflow:hidden;
}
[data-testid="stTextArea"] textarea,[data-testid="stTextInput"] input {
    background:rgba(12,20,36,.9)!important;
    border:1px solid rgba(79,209,255,.2)!important;
    border-radius:10px!important;color:var(--text)!important;
}
div[data-testid="stExpander"] {
    border:1px solid var(--border);border-radius:12px;
    background:rgba(16,26,44,.55);
}
hr {border-color:var(--border);margin:1.4rem 0;}
@media(max-width:900px) {
    .block-container {padding-left:1rem;padding-right:1rem;}
    [data-testid="stMetric"] {padding:12px;min-height:90px;}
}
</style>
""", unsafe_allow_html=True)

# ======================= HELPERS ===========================

def read_file(folder, filename):
    path = os.path.join(folder, filename)
    if not os.path.exists(path):
        return ""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def read_json_file(path):
    try:
        with open(path, "r", encoding="utf-8") as f:
            value = json.load(f)
        return value if isinstance(value, dict) else {}
    except (OSError, json.JSONDecodeError, TypeError):
        return {}


def read_jsonl_events(path):
    records = []
    if not os.path.exists(path):
        return records
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    item = json.loads(line)
                    if isinstance(item, dict):
                        records.append(item)
                except json.JSONDecodeError:
                    continue
    except OSError:
        return []
    return records


def count_events(content, pattern):
    return len(re.findall(pattern, content, re.IGNORECASE))


def event_value(event, key, fallback="N/A"):
    value = event.get(key, fallback)
    if value is None or str(value).strip() == "":
        return fallback
    return str(value)


def parse_event_time(value):
    if value is None:
        return None
    if isinstance(value, datetime):
        parsed = value
    else:
        text_value = str(value).strip()
        if not text_value:
            return None
        # Python 3.10 accepts at most six fractional-second digits.
        text_value = re.sub(
            r"(\.\d{6})\d+(?=(?:Z|[+-]\d{2}:?\d{2})?$)",
            r"\1",
            text_value,
        )
        try:
            parsed = datetime.fromisoformat(text_value.replace("Z", "+00:00"))
        except (TypeError, ValueError):
            return None
    try:
        if parsed.tzinfo is None:
            return parsed.astimezone()
        return parsed.astimezone()
    except (OverflowError, OSError, ValueError):
        return None


def local_time(value):
    parsed = parse_event_time(value)
    return parsed.strftime("%d %b %Y, %I:%M:%S %p") if parsed else "Unknown"


def valid_identity(value):
    return str(value or "").strip().lower() not in {
        "", "unknown", "n/a", "none", "null", "-"
    }


def event_assessment_map(events):
    """
    Dashboard-only rule assessment.
    Counts 4625 events for the same known username and source IP
    in the preceding 10 minutes, including the current event.
    """
    groups = {}
    parsed_by_index = {}

    for index, event in enumerate(events):
        if str(event.get("event_id", "")) != "4625":
            continue

        username = str(event.get("username", "")).strip()
        source_ip = str(event.get("source_ip", "")).strip()
        event_time = parse_event_time(event.get("event_time"))

        if not valid_identity(username) or not valid_identity(source_ip) or not event_time:
            continue

        key = (username.casefold(), source_ip.casefold())
        groups.setdefault(key, []).append((event_time, index))
        parsed_by_index[index] = (key, event_time)

    results = {}

    for key, entries in groups.items():
        entries.sort(key=lambda item: item[0])
        times = [entry[0] for entry in entries]

        for event_time, index in entries:
            left = bisect_left(times, event_time - timedelta(minutes=10))
            right = bisect_right(times, event_time)
            matching = right - left

            if matching >= 5:
                results[index] = (
                    "Threat pattern", 8,
                    f"{matching} failed logins for the same user and IP within 10 minutes"
                )
            elif matching >= 3:
                results[index] = (
                    "Review", 5,
                    f"{matching} failed logins for the same user and IP within 10 minutes"
                )
            else:
                results[index] = (
                    "Low risk", 2,
                    "Failed login recorded; this alone does not prove an attack"
                )

    for index, event in enumerate(events):
        if index in results:
            continue

        event_id = str(event.get("event_id", ""))

        if event_id == "4625":
            results[index] = (
                "Insufficient data", 0,
                "Username, source IP or event time is missing"
            )
        elif event_id == "4624":
            results[index] = (
                "No clear threat", 0,
                "Successful login; investigate unexpected account, source or time"
            )
        elif event_id == "4688":
            results[index] = (
                "Review context", 1,
                "Process creation; inspect executable and command line"
            )
        elif event_id == "4672":
            results[index] = (
                "Review context", 2,
                "Special privileges assigned; this can be normal Windows activity"
            )
        else:
            results[index] = (
                "Not assessed", 0,
                "No dashboard scoring rule for this event type"
            )

    return results


def extract_network(content):
    records = []
    for block in re.split(r"(?=Local Address:)", content):
        if "Local Address:" not in block:
            continue

        def get_value(field):
            match = re.search(rf"{re.escape(field)}:\s*(.+)", block, re.IGNORECASE)
            return match.group(1).strip() if match else "Unknown"

        records.append({
            "Local Address": get_value("Local Address"),
            "Remote Address": get_value("Remote Address"),
            "Status": get_value("Status"),
            "Process ID": get_value("Process ID"),
        })
    return records


def file_status(filename):
    return os.path.isfile(os.path.join(LOG_DIR, filename))


def make_event_rows(events, assessment_map, limit=None):
    indexed = list(enumerate(events))
    indexed.reverse()
    if limit:
        indexed = indexed[:limit]

    rows = []
    for index, event in indexed:
        verdict, score, reason = assessment_map.get(
            index, ("Not assessed", 0, "No assessment available")
        )
        rows.append({
            "Windows event time": local_time(event.get("event_time")),
            "Collection time": local_time(event.get("collected_at")),
            "Event ID": event_value(event, "event_id"),
            "Record ID": event_value(event, "record_id"),
            "Username": event_value(event, "username"),
            "Source IP": event_value(event, "source_ip"),
            "Process": event_value(event, "process_name"),
            "Assessment": verdict,
            "Risk / 10": score,
            "Reason": reason,
        })
    return rows


# ======================= LOAD DATA =========================

failed_logs = read_file(LOG_DIR, "failed_logins.txt")
success_logs = read_file(LOG_DIR, "successful_logins.txt")
powershell_logs = read_file(LOG_DIR, "powershell_activity.txt")
network_logs = read_file(LOG_DIR, "network_activity.txt")
alert_logs = read_file(LOG_DIR, "security_alerts.txt")
test_alert_logs = read_file(LOG_DIR, "test_security_alerts.txt")
legacy_live_logs = read_file(LOG_DIR, "live_security_events.txt")

json_live_events = read_jsonl_events(LIVE_JSONL_FILE)
live_total_count = len(json_live_events)

live_failed_count = sum(str(e.get("event_id", "")) == "4625" for e in json_live_events)
live_success_count = sum(str(e.get("event_id", "")) == "4624" for e in json_live_events)
live_process_count = sum(str(e.get("event_id", "")) == "4688" for e in json_live_events)
live_privileged_count = sum(str(e.get("event_id", "")) == "4672" for e in json_live_events)

if not json_live_events and legacy_live_logs:
    live_failed_count = count_events(legacy_live_logs, r"Event ID:\s*4625")
    live_success_count = count_events(legacy_live_logs, r"Event ID:\s*4624")
    live_total_count = count_events(legacy_live_logs, r"Event ID:\s*\d+")

failed_count = count_events(failed_logs, r"Event ID:\s*4625")
success_count = count_events(success_logs, r"Event ID:\s*4624")
powershell_count = count_events(powershell_logs, r"Event ID:")
network_count = count_events(network_logs, r"Remote Address:")
manual_total_count = failed_count + success_count + powershell_count + network_count

# A real alert is recognized only by the expected detector alert heading.
alert_active = bool(re.search(
    r"(?im)^\s*WARNING:\s*Possible brute-force activity!\s*$",
    alert_logs
))

heartbeat_data = read_json_file(HEARTBEAT_FILE)
heartbeat_time = parse_event_time(heartbeat_data.get("last_successful_poll"))
heartbeat_age = None

if heartbeat_time:
    heartbeat_age = (datetime.now().astimezone() - heartbeat_time).total_seconds()

collector_active = (
    heartbeat_data.get("status") == "running"
    and heartbeat_age is not None
    and -5 <= heartbeat_age <= 35
)

if collector_active:
    collector_status = "Running"
elif heartbeat_data:
    collector_status = "Stopped / stale"
else:
    collector_status = "Not started"

valid_event_times = [
    parsed for event in json_live_events
    if (parsed := parse_event_time(event.get("event_time"))) is not None
]
latest_event_time = (
    local_time(max(valid_event_times).isoformat())
    if valid_event_times else "Timestamp unavailable"
)

if heartbeat_time:
    latest_collected_time = local_time(heartbeat_time.isoformat())
else:
    collection_times = [
        parsed for event in json_live_events
        if (parsed := parse_event_time(event.get("collected_at"))) is not None
    ]
    latest_collected_time = (
        local_time(max(collection_times).isoformat())
        if collection_times else "No collection yet"
    )

new_events_last_poll = heartbeat_data.get("last_new_events", 0)
if not isinstance(new_events_last_poll, (int, float)):
    new_events_last_poll = 0

assessment_map = event_assessment_map(json_live_events)
network_records = extract_network(network_logs)

sources = [
    ("Failed logins", "failed_logins.txt"),
    ("Successful logins", "successful_logins.txt"),
    ("PowerShell", "powershell_activity.txt"),
    ("Network", "network_activity.txt"),
    ("Real detector alerts", "security_alerts.txt"),
    ("Test alerts (simulation)", "test_security_alerts.txt"),
    ("Legacy live events", "live_security_events.txt"),
    ("Structured live events", "live_security_events.jsonl"),
]

# ======================= SIDEBAR ===========================

with st.sidebar:
    st.markdown("### 🛡️ ThreatWatch")
    st.caption("SECURITY OPERATIONS CENTER")
    st.divider()

    page = st.radio(
        "WORKSPACE",
        [
            "Home / Overview",
            "Command Center",
            "Threat Hunting",
            "Security Events",
            "Authentication",
            "Network Intelligence",
            "PowerShell Analysis",
            "MITRE ATT&CK",
            "Incident Management",
        ],
        key="tw_navigation_v41",
    )

    st.divider()
    st.markdown("### SYSTEM HEALTH")
    st.markdown('<span class="green">● Dashboard online</span>', unsafe_allow_html=True)

    if collector_active:
        st.markdown('<span class="green">● Live collector updating</span>', unsafe_allow_html=True)
    else:
        st.markdown('<span class="red">● Live collector not updating</span>', unsafe_allow_html=True)

    st.caption(f"Collector: {collector_status}")
    st.caption(f"Structured Windows events: {live_total_count:,}")
    st.caption(f"Historical/manual records: {manual_total_count:,}")

    st.divider()
    st.markdown("### DATA FILES")
    for label, filename in sources:
        exists = file_status(filename)
        st.caption(f"{'📄' if exists else '⚪'} {label}: {'File available' if exists else 'File missing'}")

    st.divider()
    st.caption("THREATWATCH LAB")
    st.caption("Local SOC prototype · v4.1")

# ======================= HEADER ============================

left, right = st.columns([3.2, 1])
with left:
    st.markdown('<h1 class="main-title">🛡️ ThreatWatch</h1>', unsafe_allow_html=True)
    st.caption("LOCAL SECURITY OPERATIONS CENTER · WINDOWS TELEMETRY & THREAT REVIEW")

with right:
    st.markdown(
        f"""
        <div style="text-align:right;padding-top:18px">
            <span class="status-chip"><span class="green">●</span> LOCAL SOC LAB</span><br>
            <span class="muted" style="display:inline-block;margin-top:8px">
                Updated {datetime.now().strftime('%d %b %Y · %I:%M:%S %p')}
            </span>
        </div>
        """,
        unsafe_allow_html=True,
    )

st.divider()

# ======================= LIVE MONITORING ===================

st.markdown("### Live Monitoring")
status_cols = st.columns(4)
status_cols[0].metric("Collector status", collector_status)
status_cols[1].metric("Events stored", f"{live_total_count:,}")
status_cols[2].metric(
    "Latest Windows event",
    latest_event_time.split(", ")[-1] if latest_event_time != "Timestamp unavailable" else "Unavailable",
    help=f"Full date and time: {latest_event_time}",
)
status_cols[3].metric(
    "Latest successful poll",
    latest_collected_time.split(", ")[-1] if latest_collected_time not in ("No collection yet", "Unknown") else latest_collected_time,
    help=f"Full date and time: {latest_collected_time}",
)
st.caption(
    "Windows event time = when Windows recorded the activity. "
    "Collection time = when ThreatWatch last successfully checked Windows logs. "
    "A successful poll can contain zero new events. "
    "Collector polls every 10 seconds; dashboard refreshes every 10 seconds. "
    "Times use your computer's local time."
)

# =========================================================
# 1. HOME / OVERVIEW
# =========================================================

if page == "Home / Overview":
    st.markdown("## SOC Overview")
    st.markdown(
        '<div class="section-intro">High-level view of collected events, detector output and monitoring health.</div>',
        unsafe_allow_html=True,
    )

    with st.expander("How to read this dashboard"):
        st.markdown(
            "- **Structured Windows events:** records read from the local Windows Security log collector.\n"
            "- **Real detector output:** text written by the separate live detection engine.\n"
            "- **Simulation test:** controlled test data, not a real attack.\n"
            "- **Dashboard assessment:** simple rule-based triage, not proof of compromise.\n"
            "- **File available:** a file exists; it does not prove its monitoring script is running."
        )

    if not collector_active:
        posture, posture_color = "LIMITED — collector not updating", "orange"
    elif alert_active:
        posture, posture_color = "REVIEW REQUIRED — detector alert recorded", "red"
    else:
        posture, posture_color = "COLLECTION ACTIVE — no matching alert recorded", "green"

    st.markdown(
        f"""
        <div class="panel">
            <div class="muted" style="text-transform:uppercase;letter-spacing:.06em">CURRENT LAB STATUS</div>
            <div class="{posture_color}" style="font-size:1.35rem;margin-top:8px;font-weight:700">{posture}</div>
            <div class="muted" style="margin-top:8px">
                Collection health is not proof that the computer is threat-free or that every detector is working.
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    st.markdown("### Key Metrics")
    m1, m2, m3, m4, m5 = st.columns(5)
    m1.metric("Windows events", f"{live_total_count:,}")
    m2.metric("Failed logins · 4625", f"{live_failed_count:,}")
    m3.metric("Successful logins · 4624", f"{live_success_count:,}")
    m4.metric("PowerShell records", f"{powershell_count:,}")
    m5.metric("Network records", f"{network_count:,}")

    st.markdown("### Monitoring Health")
    h1, h2, h3 = st.columns(3)
    h1.metric("Collector", collector_status)
    h2.metric("Last Windows event", latest_event_time)
    h3.metric("Last successful poll", latest_collected_time)
    st.caption("Collector status is based on the heartbeat file. A successful poll with zero new events still counts as healthy.")

    st.markdown("### Detection Summary")
    d1, d2 = st.columns(2)
    with d1:
        if alert_active:
            st.error("REAL DETECTOR OUTPUT: Expected brute-force warning found.")
            st.code(alert_logs[-1500:])
        else:
            st.info("REAL DETECTOR OUTPUT: No matching brute-force warning found in the alert file.")
            st.caption("This does not prove that detection is working or that no attack occurred.")
    with d2:
        if test_alert_logs.strip():
            st.warning("SIMULATED TEST — not a real attack")
            st.code(test_alert_logs[-1200:])
        else:
            st.info("No simulated test alert is currently recorded.")

    st.markdown("### Recent Windows Activity")
    if json_live_events:
        st.dataframe(
            pd.DataFrame(make_event_rows(json_live_events, assessment_map, 12)),
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.info("No structured Windows events found. Start scripts\\live_collector.py.")

        st.markdown("### Event Categories")

    category_data = pd.DataFrame({
        "Category": [
            "Failed Logins",
            "Successful Logins",
            "Process Creation",
            "Special Privileges",
            "PowerShell",
            "Network",
        ],
        "Records": [
            live_failed_count,
            live_success_count,
            live_process_count,
            live_privileged_count,
            powershell_count,
            network_count,
        ],
    })

    category_data = category_data.sort_values(
        by="Records",
        ascending=True
    )

    st.bar_chart(
        category_data.set_index("Category"),
        horizontal=True,
        height=350,
        x_label="Number of Records",
        y_label="Event Category",
    )

    st.markdown("### Data File Availability")
    file_rows = [
        {"Data source": label, "File status": "File exists" if file_status(filename) else "File missing"}
        for label, filename in sources
    ]
    st.dataframe(pd.DataFrame(file_rows), use_container_width=True, hide_index=True)
    st.caption("File availability is not the same as active monitoring or successful detection.")

    st.info("Select a workspace from the sidebar to investigate authentication, network, PowerShell, events and reports.")

# =========================================================
# 2. COMMAND CENTER
# =========================================================

elif page == "Command Center":
    st.subheader("SOC Command Center")
    st.caption("Central view of Windows telemetry, collector heartbeat and detector output.")

    if st.button("↻ Refresh live telemetry", key="tw_refresh_live"):
        st.rerun()

    st.markdown("### Live Windows Security Telemetry")
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Collector", collector_status)
    c2.metric("Live failed logins", live_failed_count)
    c3.metric("Live successful logins", live_success_count)
    c4.metric("Structured events", f"{live_total_count:,}")

    if collector_active:
        st.success("Collector heartbeat is recent. The collector is reporting successful polls.")
    elif heartbeat_data:
        st.error("Heartbeat is stale or stopped. Check scripts\\live_collector.py.")
    else:
        st.warning("No collector heartbeat found. Start scripts\\live_collector.py.")

    hb1, hb2, hb3 = st.columns(3)
    hb1.metric("Last successful poll", latest_collected_time)
    hb2.metric("New events in last poll", int(new_events_last_poll))
    hb3.metric("Expected polling interval", "10 seconds")

    st.markdown("### Live Event Breakdown")
    p1, p2 = st.columns(2)
    p1.metric("Process creation · 4688", live_process_count)
    p2.metric("Special privileges · 4672", live_privileged_count)

    if json_live_events:
        st.dataframe(
            pd.DataFrame(make_event_rows(json_live_events, assessment_map, 25)),
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.info("No structured live events have been saved yet.")

    st.caption("Dashboard assessment is preliminary triage. Risk scores are not proof of compromise.")

    st.divider()
    st.markdown("### Brute-Force Detector Output")
    a1, a2 = st.columns(2)
    with a1:
        if alert_active:
            st.error("REAL DETECTOR: Matching alert format found.")
            st.code(alert_logs[-2500:])
        else:
            st.info("REAL DETECTOR: No matching brute-force alert found.")
            st.caption("The detector's operation must be tested separately.")
    with a2:
        if test_alert_logs.strip():
            st.warning("SIMULATION TEST — not a real attack")
            st.code(test_alert_logs[-1500:])
        else:
            st.info("No simulated test alert found.")

    st.divider()
    st.markdown("### Historical / Manual Log Counts")
    a, b, c, d, e = st.columns(5)
    a.metric("Failed logins", failed_count)
    b.metric("Successful logins", success_count)
    c.metric("PowerShell", powershell_count)
    d.metric("Network", network_count)
    e.metric("Total records", manual_total_count)

    x, y = st.columns([1.6, 1])
    with x:
        st.markdown("### Historical Activity Distribution")
        chart = pd.DataFrame({
            "Category": ["Failed logins", "Successful logins", "PowerShell", "Network"],
            "Events": [failed_count, success_count, powershell_count, network_count],
        })
        st.bar_chart(chart.set_index("Category"), height=280)
    with y:
        st.markdown("### Monitoring State")
        st.write("**Collector:**", collector_status)
        st.write("**Heartbeat age:**", f"{heartbeat_age:.1f} seconds" if heartbeat_age is not None else "Unavailable")
        st.write("**Detector alert file:**", "Present" if file_status("security_alerts.txt") else "Missing")
        st.write("**Structured event file:**", "Present" if file_status("live_security_events.jsonl") else "Missing")

    st.markdown("### Event Source Overview")
    event_table = pd.DataFrame([
        ["Failed logins", "4625", live_failed_count],
        ["Successful logins", "4624", live_success_count],
        ["Process creation", "4688", live_process_count],
        ["Special privileges", "4672", live_privileged_count],
        ["PowerShell historical log", "Operational / file-based", powershell_count],
        ["Network historical log", "Snapshot / file-based", network_count],
    ], columns=["Event source", "Event ID / source", "Recorded count"])
    st.dataframe(event_table, use_container_width=True, hide_index=True)

# =========================================================
# 3. THREAT HUNTING
# =========================================================

elif page == "Threat Hunting":
    st.subheader("Threat Hunting Workspace")
    st.caption("Search available telemetry. A match is evidence to investigate, not an automatic incident verdict.")

    search = st.text_input("Search telemetry", placeholder="Event ID, username, IP, process or record ID...")
    selected_source = st.selectbox(
        "Data source",
        [
            "All Sources", "Failed Logins", "Successful Logins", "PowerShell",
            "Network", "Legacy Live Security Events", "Structured Live Security Events",
        ],
        key="threat_hunting_source",
    )

    structured_text = "\n".join(json.dumps(event, ensure_ascii=False) for event in json_live_events)
    source_map = {
        "Failed Logins": failed_logs,
        "Successful Logins": success_logs,
        "PowerShell": powershell_logs,
        "Network": network_logs,
        "Legacy Live Security Events": legacy_live_logs,
        "Structured Live Security Events": structured_text,
    }

    content = "\n\n".join(source_map.values()) if selected_source == "All Sources" else source_map[selected_source]
    if search:
        matches = [line for line in content.splitlines() if search.casefold() in line.casefold()]
        st.metric("Matching lines", len(matches))
        st.text_area("Hunting results", "\n".join(matches) if matches else "No matches found.", height=350, key="tw_hunting_results")
    else:
        st.info("Enter a search term to start an investigation.")

    st.divider()
    q1, q2, q3 = st.columns(3)
    q1.metric("Historical authentication records", failed_count + success_count)
    q2.metric("PowerShell records", powershell_count)
    q3.metric("Structured live events", live_total_count)

# =========================================================
# 4. SECURITY EVENTS
# =========================================================

elif page == "Security Events":
    st.subheader("Security Event Explorer")
    event_source = st.selectbox(
        "Select event source",
        [
            "Failed Logins", "Successful Logins", "PowerShell Activity",
            "Network Activity", "Real Security Alerts", "Simulated Test Alerts",
            "Structured Live Events",
        ],
        key="tw_security_event_source",
    )

    source_content = {
        "Failed Logins": failed_logs,
        "Successful Logins": success_logs,
        "PowerShell Activity": powershell_logs,
        "Network Activity": network_logs,
        "Real Security Alerts": alert_logs,
        "Simulated Test Alerts": test_alert_logs,
    }
    filter_value = st.text_input("Filter event content", key="tw_security_event_filter")

    if event_source == "Structured Live Events":
        filtered = json_live_events
        if filter_value:
            filtered = [
                event for event in filtered
                if filter_value.casefold() in json.dumps(event, ensure_ascii=False).casefold()
            ]
        if filtered:
            rows = []
            for event in filtered[-300:][::-1]:
                verdict, score, reason = assess_single_for_display(event, json_live_events)
                rows.append({
                    "Windows event time": local_time(event.get("event_time")),
                    "Collection time": local_time(event.get("collected_at")),
                    "Event ID": event_value(event, "event_id"),
                    "Username": event_value(event, "username"),
                    "Source IP": event_value(event, "source_ip"),
                    "Assessment": verdict,
                    "Risk / 10": score,
                    "Reason": reason,
                })
            st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)
            st.caption("Rule-based triage only. Inspect raw Windows event details before declaring an incident.")
        else:
            st.info("No matching structured live events.")
        with st.expander("View raw structured event details"):
            raw = "\n".join(json.dumps(item, indent=2, ensure_ascii=False) for item in filtered)
            st.code(raw if raw else "No matching records.", language="json")
        download_content = "\n".join(json.dumps(item, ensure_ascii=False) for item in filtered)
    else:
        content = source_content[event_source]
        if filter_value:
            content = "\n".join(line for line in content.splitlines() if filter_value.casefold() in line.casefold())
        st.text_area("Event details", content if content else "No matching event records.", height=430, key="tw_security_event_details")
        download_content = content

    st.download_button(
        "Download events",
        download_content if download_content else "No records",
        file_name="threatwatch_events.txt",
        key="tw_download_events",
    )

# Helper used by the Security Events table.
def assess_single_for_display(event, all_events):
    event_id = str(event.get("event_id", ""))
    if event_id == "4625":
        username = str(event.get("username", "")).strip()
        source_ip = str(event.get("source_ip", "")).strip()
        current_time = parse_event_time(event.get("event_time"))
        if not valid_identity(username) or not valid_identity(source_ip) or not current_time:
            return "Insufficient data", 0, "Username, source IP or event time is missing"

        matching = 0
        for candidate in all_events:
            if str(candidate.get("event_id", "")) != "4625":
                continue
            if str(candidate.get("username", "")).strip().casefold() != username.casefold():
                continue
            if str(candidate.get("source_ip", "")).strip().casefold() != source_ip.casefold():
                continue
            candidate_time = parse_event_time(candidate.get("event_time"))
            if candidate_time and timedelta(0) <= current_time - candidate_time <= timedelta(minutes=10):
                matching += 1

        if matching >= 5:
            return "Threat pattern", 8, f"{matching} failed logins for same user and IP within 10 minutes"
        if matching >= 3:
            return "Review", 5, f"{matching} failed logins for same user and IP within 10 minutes"
        return "Low risk", 2, "Failed login recorded; not proof of attack"

    return {
        "4624": ("No clear threat", 0, "Successful login; investigate unexpected context"),
        "4688": ("Review context", 1, "Process creation; inspect executable and command line"),
        "4672": ("Review context", 2, "Special privileges assigned; may be normal"),
    }.get(event_id, ("Not assessed", 0, "No scoring rule for this event type"))

# =========================================================
# 5. AUTHENTICATION
# =========================================================

if page == "Authentication":
    st.subheader("Authentication Monitoring")
    x, y, z = st.columns(3)
    x.metric("Historical failed logins", failed_count)
    y.metric("Historical successful logins", success_count)
    z.metric("Live failed logins · 4625", live_failed_count)

    st.markdown("### Live Authentication Events")
    auth_events = [
        event for event in json_live_events
        if str(event.get("event_id", "")) in ("4624", "4625")
    ]
    if auth_events:
        rows = []
        for event in auth_events[-100:][::-1]:
            verdict, score, reason = assess_single_for_display(event, json_live_events)
            rows.append({
                "Windows event time": local_time(event.get("event_time")),
                "Collection time": local_time(event.get("collected_at")),
                "Event ID": event_value(event, "event_id"),
                "Username": event_value(event, "username"),
                "Source IP": event_value(event, "source_ip"),
                "Record ID": event_value(event, "record_id"),
                "Assessment": verdict,
                "Risk / 10": score,
            })
        st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)
    else:
        st.info("No structured live authentication events found.")

    failed_tab, success_tab = st.tabs(["Historical failed authentication", "Historical successful authentication"])
    with failed_tab:
        st.text_area("Failed login details", failed_logs if failed_logs else "No records found.", height=300, key="tw_auth_failed")
    with success_tab:
        st.text_area("Successful login details", success_logs if success_logs else "No records found.", height=300, key="tw_auth_success")

    st.info("A successful login is not automatically malicious. Review account, source, time and surrounding activity.")

# =========================================================
# 6. NETWORK INTELLIGENCE
# =========================================================

elif page == "Network Intelligence":
    st.subheader("Network Intelligence Center")
    st.caption("Connection snapshots from the network monitor. A connection alone is not proof of an attack.")

    established = sum(
        record["Status"].upper() == "ESTABLISHED"
        for record in network_records
    )
    x, y = st.columns(2)
    x.metric("Recorded network entries", network_count)
    y.metric("Established connections in parsed snapshot", established)

    if network_records:
        network_df = pd.DataFrame(network_records)
        status_filter = st.selectbox(
            "Filter connection status",
            ["All", "ESTABLISHED", "LISTEN", "TIME_WAIT", "CLOSE_WAIT"],
            key="tw_network_status",
        )
        if status_filter != "All":
            network_df = network_df[network_df["Status"].str.upper() == status_filter]
        st.dataframe(network_df, use_container_width=True, hide_index=True)
        st.download_button(
            "Export network CSV",
            network_df.to_csv(index=False),
            file_name="threatwatch_network.csv",
            key="tw_network_download",
        )
    else:
        st.warning("No network connection records available.")

    st.divider()
    st.text_area("Raw network telemetry", network_logs if network_logs else "No network data.", height=250, key="tw_network_raw")
    st.caption("These are snapshots from the network monitor, not continuous packet capture.")

# =========================================================
# 7. POWERSHELL ANALYSIS
# =========================================================

elif page == "PowerShell Analysis":
    st.subheader("PowerShell Activity Analysis")
    st.caption("Review recorded PowerShell activity. Startup events alone do not prove malicious execution.")

    ps_exists = file_status("powershell_activity.txt")
    x, y = st.columns(2)
    x.metric("Recorded events", powershell_count)
    y.metric("Log file", "Available" if ps_exists else "Missing")

    search = st.text_input("Search PowerShell activity", key="tw_powershell_search")
    content = powershell_logs
    if search:
        content = "\n".join(line for line in content.splitlines() if search.casefold() in line.casefold())

    st.text_area("PowerShell event details", content if content else "No PowerShell records found.", height=400, key="tw_powershell_details")
    st.warning("To identify suspicious PowerShell commands, the collector must capture command-line or script-block details. Event counts alone are insufficient.")

# =========================================================
# 8. MITRE ATT&CK
# =========================================================

elif page == "MITRE ATT&CK":
    st.subheader("MITRE ATT&CK Framework")
    st.caption("These are lab scenario mappings, not confirmation that an ATT&CK technique occurred.")

    techniques = pd.DataFrame([
        ["T1110", "Brute Force", "Credential Access", "Repeated failed authentication attempts; investigate the pattern."],
        ["T1078", "Valid Accounts", "Initial Access / Persistence / Privilege Escalation / Defense Evasion", "Unexpected successful authentication may warrant investigation; a login alone does not prove misuse."],
        ["T1059.001", "PowerShell", "Execution", "Potentially relevant when suspicious PowerShell commands or scripts are observed."],
    ], columns=["Technique ID", "Technique", "Tactic", "Lab Scenario"])

    st.dataframe(techniques, use_container_width=True, hide_index=True)
    st.divider()

    selected = st.selectbox("Inspect MITRE technique", techniques["Technique ID"].tolist(), key="tw_mitre_technique")
    details = techniques[techniques["Technique ID"] == selected].iloc[0]
    st.markdown(
        f"""
        <div class="panel">
            <h3 style="margin-top:0">{details['Technique ID']} — {details['Technique']}</h3>
            <p><b>Tactic:</b> {details['Tactic']}</p>
            <p><b>Lab scenario:</b> {details['Lab Scenario']}</p>
        </div>
        """,
        unsafe_allow_html=True,
    )
    st.info("Technique mapping provides investigative context. It is not proof of an attack.")

# =========================================================
# 9. INCIDENT MANAGEMENT
# =========================================================

elif page == "Incident Management":
    st.subheader("Incident Management Center")
    st.caption("Review report files and keep real detector output separate from simulation tests.")

    report_files = [
        ("Incident report", "incident_report.txt"),
        ("MITRE mapping report", "mitre_mapping.txt"),
        ("Alert test report", "alert_test_report.txt"),
    ]
    report_data = []
    for title, filename in report_files:
        report_data.append((title, filename, read_file(REPORT_DIR, filename)))

    x, y, z = st.columns(3)
    for column, item in zip([x, y, z], report_data):
        title, filename, content = item
        column.metric(title, "Available" if content.strip() else "Not generated")

    st.divider()
    for title, filename, content in report_data:
        with st.expander(title):
            if content.strip():
                st.text_area(title + " content", content, height=240, key="tw_report_" + filename)
                st.download_button("Download " + title, content, file_name=filename, key="tw_download_" + filename)
            else:
                st.info("This report has not been generated.")

    st.markdown("### Real Detector Output")
    if alert_active:
        st.error("Expected brute-force warning format found in the real detector output file.")
        st.code(alert_logs)
    elif alert_logs.strip():
        st.info("Detector output file contains text, but no recognized brute-force warning was found.")
        st.code(alert_logs[-2000:])
    else:
        st.info("No real detector output recorded. This does not prove the detector is operating correctly.")

    st.markdown("### Simulation Test Output")
    if test_alert_logs.strip():
        st.warning("SIMULATED TEST — not a real security incident")
        st.code(test_alert_logs)
    else:
        st.info("No simulation test output found.")

    st.markdown("### Investigation Summary")
    summary = pd.DataFrame([
        ["Historical failed logins", failed_count],
        ["Historical successful logins", success_count],
        ["Live failed logins", live_failed_count],
        ["Live successful logins", live_success_count],
        ["PowerShell records", powershell_count],
        ["Network records", network_count],
    ], columns=["Investigation area", "Recorded events"])
    st.dataframe(summary, use_container_width=True, hide_index=True)

# ======================= FOOTER ===========================

st.divider()
footer_left, footer_right = st.columns(2)
with footer_left:
    st.caption("THREATWATCH | SECURITY OPERATIONS PLATFORM")
with footer_right:
    st.markdown(
        '<div style="text-align:right"><span class="muted">Local SOC Lab · v4.1 Improved · 2026</span></div>',
        unsafe_allow_html=True,
    )
