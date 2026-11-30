from pathlib import Path
import pandas as pd
import streamlit as st
from analyzer import parse_auth_log, detect_findings, findings_to_csv

st.set_page_config(page_title="Security Log Analyzer", page_icon="🛡️", layout="wide")
st.title("🛡️ Security Log Analyzer & Threat Detection")
st.caption("Local, defensive analysis of Linux SSH authentication logs. Findings are heuristic indicators for investigation, not proof of compromise.")

SAMPLE_PATH = Path(__file__).parent / "sample_logs" / "auth.log"
MAX_BYTES = 10 * 1024 * 1024

with st.sidebar:
    st.header("Analysis settings")
    brute_threshold = st.slider("Failed attempts for brute-force rule", 3, 30, 5)
    spray_threshold = st.slider("Distinct usernames for spraying rule", 3, 20, 5)
    window_minutes = st.slider("Detection window (minutes)", 1, 60, 10)
    lookback_minutes = st.slider("Success lookback (minutes)", 1, 120, 30)
    st.divider()
    uploaded = st.file_uploader("Upload auth log (.log or .txt)", type=["log", "txt"])

if uploaded is not None:
    if uploaded.size > MAX_BYTES:
        st.error("File exceeds the 10 MB upload limit.")
        st.stop()
    try:
        log_text = uploaded.getvalue().decode("utf-8", errors="replace")
        source_label = uploaded.name
    except Exception:
        st.error("Could not read this file.")
        st.stop()
else:
    log_text = SAMPLE_PATH.read_text(encoding="utf-8")
    source_label = "Included synthetic sample"

st.info(f"Data source: **{source_label}** · Processing occurs locally in this app.")
events = parse_auth_log(log_text)
findings = detect_findings(
    events,
    brute_force_threshold=brute_threshold,
    spray_user_threshold=spray_threshold,
    window_minutes=window_minutes,
    success_lookback_minutes=lookback_minutes,
)

successes = sum(e.event_type == "success" for e in events)
failures = sum(e.event_type == "failure" for e in events)
unique_ips = len({e.source_ip for e in events})
cols = st.columns(5)
for col, label, value in zip(cols,
    ["Login events", "Successful", "Failed", "Unique source IPs", "Findings"],
    [len(events), successes, failures, unique_ips, len(findings)]):
    col.metric(label, value)

st.subheader("Security findings")
if findings:
    frame = pd.DataFrame([f.as_dict() for f in findings])
    st.dataframe(frame[["severity", "rule", "source_ip", "username", "event_count", "first_observed", "last_observed"]],
                 use_container_width=True, hide_index=True)
    for index, finding in enumerate(findings, 1):
        with st.expander(f"{finding.severity} · {finding.rule} · {finding.source_ip} · {index}"):
            st.write(finding.description)
            st.write("**Usernames:** " + ", ".join(finding.usernames))
            st.write("**Evidence (original log lines):**")
            for line in finding.evidence:
                st.code(line, language="text")
    st.download_button("Download findings as CSV", findings_to_csv(findings),
                       file_name="security_findings.csv", mime="text/csv")
else:
    st.success("No configured detection rules matched the parsed events.")

st.subheader("Parsed authentication events")
if events:
    event_frame = pd.DataFrame([{
        "timestamp": e.timestamp.isoformat(sep=" "),
        "username": e.username, "source_ip": e.source_ip,
        "event_type": e.event_type, "auth_method": e.auth_method,
        "raw_log": e.raw
    } for e in events])
    st.dataframe(event_frame, use_container_width=True, hide_index=True)
else:
    st.warning("No supported SSH login events were found. Check that the file contains sshd authentication records.")

with st.expander("About detection and limitations"):
    st.markdown("""
    - Rules identify patterns in the supplied log only; events may be incomplete or rotated.
    - Traditional syslog timestamps do not include a year, so the current year is assumed.
    - Brute-force and spraying alerts are heuristics; shared NAT addresses and legitimate administration can cause false positives.
    - The application does not block addresses, scan networks, execute log content, or transmit logs to external services.
    - Supported records include OpenSSH `Failed password`, `Invalid user`, and `Accepted` messages.
    """)
