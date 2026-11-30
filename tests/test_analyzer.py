import unittest
from datetime import datetime
from analyzer import parse_auth_log, detect_findings, findings_to_csv

class AnalyzerTests(unittest.TestCase):
    def setUp(self):
        self.logs = "\n".join([
            "Nov 30 09:00:00 host sshd[1]: Failed password for root from 203.0.113.5 port 22 ssh2",
            "Nov 30 09:02:00 host sshd[2]: Failed password for admin from 203.0.113.5 port 22 ssh2",
            "Nov 30 09:04:00 host sshd[3]: Failed password for guest from 203.0.113.5 port 22 ssh2",
            "Nov 30 09:06:00 host sshd[4]: Failed password for test from 203.0.113.5 port 22 ssh2",
            "Nov 30 09:08:00 host sshd[5]: Failed password for dev from 203.0.113.5 port 22 ssh2",
            "Nov 30 09:09:00 host sshd[6]: Accepted password for dev from 203.0.113.5 port 22 ssh2",
        ])

    def test_failed_login_parsing(self):
        events = parse_auth_log(self.logs, year=2026)
        self.assertEqual(events[0].event_type, "failure")
        self.assertEqual(events[0].username, "root")

    def test_successful_login_parsing_and_method(self):
        events = parse_auth_log(self.logs, year=2026)
        self.assertEqual(events[-1].event_type, "success")
        self.assertEqual(events[-1].auth_method, "password")

    def test_invalid_line_ignored(self):
        self.assertEqual(parse_auth_log("garbage\nunrelated sshd text"), [])

    def test_duplicate_line_deduplication(self):
        line = "Nov 30 09:00:00 host sshd[1]: Failed password for root from 203.0.113.5 port 22 ssh2"
        self.assertEqual(len(parse_auth_log(line + "\n" + line, year=2026)), 1)

    def test_brute_force_and_spraying(self):
        events = parse_auth_log(self.logs, year=2026)
        rules = {f.rule for f in detect_findings(events)}
        self.assertIn("Brute-force pattern", rules)
        self.assertIn("Password-spraying pattern", rules)

    def test_success_after_failures(self):
        events = parse_auth_log(self.logs, year=2026)
        self.assertIn("Successful login after repeated failures",
                      {f.rule for f in detect_findings(events)})

    def test_window_boundary_excludes_old_event(self):
        lines = [
            "Nov 30 09:00:00 host sshd[1]: Failed password for root from 203.0.113.5 port 22 ssh2",
            "Nov 30 09:10:00 host sshd[2]: Failed password for root from 203.0.113.5 port 22 ssh2",
            "Nov 30 09:10:01 host sshd[3]: Failed password for root from 203.0.113.5 port 22 ssh2",
        ]
        events = parse_auth_log("\n".join(lines), year=2026)
        findings = detect_findings(events, brute_force_threshold=3, spray_user_threshold=10)
        self.assertFalse(any(f.rule == "Brute-force pattern" for f in findings))

    def test_iso_timestamp(self):
        line = "2026-11-30T09:00:00Z host sshd[9]: Accepted publickey for alice from 192.0.2.8 port 22 ssh2"
        event = parse_auth_log(line)[0]
        self.assertEqual(event.username, "alice")

    def test_csv_export(self):
        findings = detect_findings(parse_auth_log(self.logs, year=2026))
        csv_text = findings_to_csv(findings)
        self.assertIn("severity,rule,source_ip", csv_text)
        self.assertIn("203.0.113.5", csv_text)

if __name__ == "__main__":
    unittest.main()
