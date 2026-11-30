"""Local parser and heuristic detections for Linux SSH authentication logs."""
from __future__ import annotations

import csv
import io
import ipaddress
import re
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Iterable, Optional

SYSLOG_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<time>\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+"
    r"(?P<process>sshd)(?:\[(?P<pid>\d+)\])?:\s*(?P<message>.*)$"
)
ISO_RE = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?"
    r"(?:Z|[+-]\d{2}:\d{2})?)\s+(?P<host>\S+)\s+"
    r"(?P<process>sshd)(?:\[(?P<pid>\d+)\])?:\s*(?P<message>.*)$"
)
FAILED_RE = re.compile(r"Failed password for (?:(?:invalid user)\s+)?(?P<user>\S+) from (?P<ip>\S+)")
INVALID_USER_RE = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>\S+)")
ACCEPTED_RE = re.compile(r"Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+)")
DISCONNECT_RE = re.compile(r"Connection closed by authenticating user (?P<user>\S+) (?P<ip>\S+)")
MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}

@dataclass(frozen=True)
class LoginEvent:
    timestamp: datetime
    source_ip: str
    username: str
    event_type: str
    auth_method: str
    raw: str

@dataclass
class Finding:
    severity: str
    rule: str
    source_ip: str
    username: str
    event_count: int
    first_observed: datetime
    last_observed: datetime
    usernames: list[str]
    evidence: list[str]
    description: str

    def as_dict(self) -> dict:
        return {
            "severity": self.severity, "rule": self.rule, "source_ip": self.source_ip,
            "username": self.username, "event_count": self.event_count,
            "first_observed": self.first_observed.isoformat(sep=" "),
            "last_observed": self.last_observed.isoformat(sep=" "),
            "usernames": ", ".join(self.usernames), "description": self.description,
        }

def _parse_timestamp(line: str, year: Optional[int] = None) -> tuple[Optional[datetime], Optional[str]]:
    match = ISO_RE.match(line)
    if match:
        value = match.group("timestamp").replace("Z", "+00:00")
        try:
            return datetime.fromisoformat(value), match.group("message")
        except ValueError:
            return None, None
    match = SYSLOG_RE.match(line)
    if match:
        try:
            # Linux auth.log omits year; current year is a practical local default.
            stamp = datetime.strptime(
                f"{year or datetime.now().year} {MONTHS[match.group('month')]} "
                f"{int(match.group('day'))} {match.group('time')}",
                "%Y %m %d %H:%M:%S")
            return stamp, match.group("message")
        except (ValueError, KeyError):
            return None, None
    return None, None

def parse_auth_log(text: str, year: Optional[int] = None) -> list[LoginEvent]:
    """Parse supported sshd login records; unrelated/malformed lines are ignored."""
    events: list[LoginEvent] = []
    seen: set[tuple] = set()
    for line in text.splitlines():
        timestamp, message = _parse_timestamp(line.strip(), year=year)
        if timestamp is None or message is None:
            continue
        match = ACCEPTED_RE.search(message)
        event_type, method = "success", ""
        if match:
            username, raw_ip, method = match.group("user"), match.group("ip"), match.group("method")
        else:
            match = FAILED_RE.search(message) or INVALID_USER_RE.search(message)
            if match:
                username, raw_ip = match.group("user"), match.group("ip")
                event_type = "failure"
            else:
                continue
        # Strip common trailing punctuation, then require a valid IP literal.
        raw_ip = raw_ip.rstrip(".,;")
        try:
            source_ip = str(ipaddress.ip_address(raw_ip))
        except ValueError:
            continue
        key = (timestamp, source_ip, username, event_type, method, line)
        if key in seen:
            continue
        seen.add(key)
        events.append(LoginEvent(timestamp, source_ip, username, event_type, method, line))
    return sorted(events, key=lambda e: e.timestamp)

def _windows(events: Iterable[LoginEvent], predicate, window: timedelta):
    """Yield contiguous sliding windows ending at each qualifying event."""
    selected = sorted((e for e in events if predicate(e)), key=lambda e: e.timestamp)
    left = 0
    for right, event in enumerate(selected):
        while selected[left].timestamp < event.timestamp - window:
            left += 1
        group = selected[left:right + 1]
        yield group

def detect_findings(
    events: list[LoginEvent],
    brute_force_threshold: int = 5,
    spray_user_threshold: int = 5,
    window_minutes: int = 10,
    success_lookback_minutes: int = 30,
) -> list[Finding]:
    if min(brute_force_threshold, spray_user_threshold, window_minutes, success_lookback_minutes) < 1:
        raise ValueError("Thresholds and time windows must be at least 1.")
    findings: list[Finding] = []
    window = timedelta(minutes=window_minutes)
    by_ip: dict[str, list[LoginEvent]] = defaultdict(list)
    for event in events:
        by_ip[event.source_ip].append(event)

    for ip, ip_events in by_ip.items():
        failures = [e for e in ip_events if e.event_type == "failure"]
        # Use qualifying windows, deduplicated by (rule, IP, evidence line set).
        emitted = set()
        for group in _windows(failures, lambda e: True, window):
            if len(group) >= brute_force_threshold:
                key = tuple(e.raw for e in group)
                if key not in emitted:
                    emitted.add(key)
                    users = sorted({e.username for e in group})
                    findings.append(Finding(
                        "HIGH", "Brute-force pattern", ip, users[0] if len(users) == 1 else "Multiple",
                        len(group), group[0].timestamp, group[-1].timestamp, users,
                        [e.raw for e in group],
                        f"{len(group)} failed login attempts from one IP within {window_minutes} minutes."
                    ))
        emitted_spray = set()
        for group in _windows(failures, lambda e: True, window):
            users = sorted({e.username for e in group})
            if len(users) >= spray_user_threshold:
                key = tuple(e.raw for e in group)
                if key not in emitted_spray:
                    emitted_spray.add(key)
                    findings.append(Finding(
                        "MEDIUM", "Password-spraying pattern", ip, "Multiple", len(group),
                        group[0].timestamp, group[-1].timestamp, users, [e.raw for e in group],
                        f"One IP attempted {len(users)} distinct usernames within {window_minutes} minutes."
                    ))
        for success in (e for e in ip_events if e.event_type == "success"):
            prior = [e for e in failures if timedelta(0) <= success.timestamp - e.timestamp <= timedelta(minutes=success_lookback_minutes)]
            if len(prior) >= brute_force_threshold:
                relevant = prior + [success]
                findings.append(Finding(
                    "HIGH", "Successful login after repeated failures", ip, success.username,
                    len(relevant), relevant[0].timestamp, success.timestamp,
                    sorted({e.username for e in relevant}), [e.raw for e in relevant],
                    f"A successful login followed {len(prior)} failures from the same IP within {success_lookback_minutes} minutes. Investigate; this is not proof of compromise."
                ))
    # Stable output order; multiple overlapping windows are retained as separate evidence groups.
    return sorted(findings, key=lambda f: (f.first_observed, f.rule, f.source_ip))

def analyze_log_text(text: str, **kwargs):
    events = parse_auth_log(text)
    return events, detect_findings(events, **kwargs)

def findings_to_csv(findings: list[Finding]) -> str:
    output = io.StringIO()
    fields = ["severity", "rule", "source_ip", "username", "event_count",
              "first_observed", "last_observed", "usernames", "description"]
    writer = csv.DictWriter(output, fieldnames=fields)
    writer.writeheader()
    for finding in findings:
        writer.writerow(finding.as_dict())
    return output.getvalue()
