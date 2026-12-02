
"""
CYB 333 - Security Automation
Automated Unit Tests
Author: David Noble

Validates log parsing, threat detection,
configurable thresholds, and time windows.
"""

import unittest
from pathlib import Path
from security_monitor import parse_logs, detect_threats


BASE_DIR = Path(__file__).resolve().parent.parent
LOG_FILE = BASE_DIR / "logs" / "auth.log"


class TestSecurityMonitor(unittest.TestCase):

    def setUp(self):
        """Load sample authentication events."""
        self.events = parse_logs(LOG_FILE, 2026)

    def test_total_events(self):
        """Verify the total number of login attempts."""
        self.assertEqual(len(self.events), 10)

    def test_successful_logins(self):
        """Verify successful login detection."""
        successful = sum(
            event["status"] == "Accepted"
            for event in self.events
        )
        self.assertEqual(successful, 4)

    def test_failed_logins(self):
        """Verify failed login detection."""
        failed = sum(
            event["status"] == "Failed"
            for event in self.events
        )
        self.assertEqual(failed, 6)

    def test_brute_force_detection(self):
        """Verify detection of suspicious login activity."""
        alerts = detect_threats(self.events, 5, 5)
        self.assertEqual(len(alerts), 1)

    def test_suspicious_ip(self):
        """Verify the correct source IP is identified."""
        alerts = detect_threats(self.events, 5, 5)
        self.assertEqual(alerts[0]["ip"], "198.51.100.25")

    def test_high_threshold(self):
        """Verify no alert below the configured threshold."""
        alerts = detect_threats(self.events, 6, 5)
        self.assertEqual(len(alerts), 0)

    def test_time_window(self):
        """Verify the one-minute detection boundary."""
        alerts = detect_threats(self.events, 5, 1)
        self.assertEqual(len(alerts), 1)

    def test_alert_severity(self):
        """Verify the generated alert severity."""
        alerts = detect_threats(self.events, 5, 5)
        self.assertEqual(alerts[0]["severity"], "HIGH")

    def test_empty_events(self):
        """Verify safe handling of an empty event list."""
        alerts = detect_threats([], 5, 5)
        self.assertEqual(len(alerts), 0)


if __name__ == "__main__":
    unittest.main()
