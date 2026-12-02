
"""
CYB 333 - Security Automation
Project: Python-Based Security Log Monitoring and Alert System
Author: David Noble

Analyzes SSH authentication logs, detects suspicious login
activity, and generates timestamped CSV security reports.
"""

import re
import csv
import argparse
from datetime import datetime, timedelta
from collections import defaultdict, deque
from pathlib import Path


# Default security detection settings
FAILED_THRESHOLD = 5
TIME_WINDOW = 5

# Project file locations
BASE_DIR = Path(__file__).resolve().parent
LOG_FILE = BASE_DIR / "logs" / "auth.log"
REPORT_DIR = BASE_DIR / "reports"


# Extract authentication events from the log file
def parse_logs(log_file, year):
    events = []

    pattern = re.compile(
        r"^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})"
        r".*sshd\[\d+\]: (Failed|Accepted) "
        r"password for (?:invalid user )?(\S+) from (\S+)"
    )

    with open(log_file, "r", encoding="utf-8") as file:
        for line in file:
            match = pattern.search(line)

            if match:
                timestamp, status, username, ip = match.groups()

                event_time = datetime.strptime(
                    f"{year} {timestamp}",
                    "%Y %b %d %H:%M:%S"
                )

                events.append({
                    "timestamp": event_time,
                    "status": status,
                    "username": username,
                    "ip": ip
                })

    return sorted(events, key=lambda event: event["timestamp"])


# Detect repeated failed login attempts within a time window
def detect_threats(events, threshold, window_minutes):
    failed_attempts = defaultdict(deque)
    alerts = []
    alerted_ips = set()

    for event in events:
        if event["status"] != "Failed":
            continue

        ip = event["ip"]
        timestamp = event["timestamp"]
        attempts = failed_attempts[ip]

        attempts.append(timestamp)

        # Remove attempts outside the configured time window
        while attempts and (
            timestamp - attempts[0]
        ) > timedelta(minutes=window_minutes):
            attempts.popleft()

        # Generate one alert per suspicious IP per analysis
        if len(attempts) >= threshold and ip not in alerted_ips:
            alerts.append({
                "timestamp": timestamp,
                "ip": ip,
                "failed_attempts": len(attempts),
                "severity": "HIGH",
                "reason": "Potential SSH brute-force activity"
            })

            alerted_ips.add(ip)

    return alerts


# Generate a timestamped CSV security report
def generate_report(alerts):
    REPORT_DIR.mkdir(exist_ok=True)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    report_file = REPORT_DIR / f"security_report_{timestamp}.csv"

    fields = [
        "timestamp",
        "ip",
        "failed_attempts",
        "severity",
        "reason"
    ]

    with open(report_file, "w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fields)
        writer.writeheader()
        writer.writerows(alerts)

    return report_file


# Main program
def main():
    parser = argparse.ArgumentParser(
        description="SSH Security Log Monitoring and Alert System"
    )

    parser.add_argument(
        "--log", type=Path, default=LOG_FILE,
        help="Path to authentication log"
    )

    parser.add_argument(
        "--threshold", type=int, default=FAILED_THRESHOLD,
        help="Number of failed attempts required for an alert"
    )

    parser.add_argument(
        "--window", type=int, default=TIME_WINDOW,
        help="Detection time window in minutes"
    )

    parser.add_argument(
        "--year", type=int, default=datetime.now().year,
        help="Year associated with the authentication logs"
    )

    args = parser.parse_args()

    if args.threshold < 1 or args.window < 1:
        parser.error("Threshold and time window must be positive.")

    print("=" * 60)
    print("SECURITY LOG MONITORING AND ALERT SYSTEM")
    print("CYB 333 - Security Automation")
    print("=" * 60)

    try:
        events = parse_logs(args.log, args.year)

        successful = sum(
            event["status"] == "Accepted" for event in events
        )

        failed = sum(
            event["status"] == "Failed" for event in events
        )

        alerts = detect_threats(
            events, args.threshold, args.window
        )

        print(f"\nLog file: {args.log}")
        print(f"Detection threshold: {args.threshold} failures")
        print(f"Time window: {args.window} minutes")

        print("\n--- AUTHENTICATION SUMMARY ---")
        print(f"Total login attempts: {len(events)}")
        print(f"Successful logins: {successful}")
        print(f"Failed logins: {failed}")
        print(f"Security alerts: {len(alerts)}")

        print("\n--- SECURITY ALERTS ---")

        if alerts:
            for alert in alerts:
                print(f"\n[ALERT] {alert['reason']}")
                print(f"Source IP: {alert['ip']}")
                print(f"Failed attempts: {alert['failed_attempts']}")
                print(f"Severity: {alert['severity']}")
                print(f"Timestamp: {alert['timestamp']}")
        else:
            print("No suspicious login activity detected.")

        report = generate_report(alerts)

        print(f"\nReport saved to: {report}")
        print("\nSecurity log analysis completed successfully.")

    except FileNotFoundError:
        print("ERROR: Authentication log file was not found.")
        return 1

    except (OSError, ValueError) as error:
        print(f"ERROR: {error}")
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
