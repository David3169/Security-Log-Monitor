
# Security Log Monitoring and Alert System

## Author
David Noble  
National University  
CYB 333 - Security Automation

## Project Overview

This project is a Python-based security automation tool designed
to analyze SSH authentication logs, identify suspicious login
activity, and automatically generate security alerts and CSV
reports.

The program simulates a defensive cybersecurity workflow that
could be used by security operations center (SOC) analysts to
identify potential brute-force attacks and investigate suspicious
authentication activity.

## Features

- Automated SSH authentication log analysis
- Successful and failed login tracking
- Potential brute-force attack detection
- Configurable failed login thresholds
- Configurable detection time windows
- Source IP address identification
- High-severity security alerts
- Automated timestamped CSV reports
- Error handling for missing log files
- Nine automated unit tests

## Development Environment

- Windows
- Visual Studio Code
- Anaconda
- Python 3.12.16
- Git
- GitHub

## Python Dependencies

This project uses Python standard library modules:

- re
- csv
- argparse
- datetime
- collections
- pathlib
- unittest

No additional Python packages are required.

## Project Structure

    Security-Log-Monitor/
    |-- security_monitor.py
    |-- README.md
    |-- logs/
    |   |-- auth.log
    |-- reports/
    |-- tests/
        |-- test_security_monitor.py

## Setup Instructions

1. Clone or download the GitHub repository.
2. Open the project folder in Visual Studio Code.
3. Ensure Python 3 is installed.
4. Open a terminal in the project directory.

If using the CYB333 Anaconda environment, activate it:

    conda activate cyb333

## Running the Program

Run the default security analysis:

    python security_monitor.py

The default detection settings are five failed login attempts
from the same IP address within five minutes.

## Custom Detection Settings

Change the failed login threshold:

    python security_monitor.py --threshold 6 --window 5

Change the detection time window:

    python security_monitor.py --threshold 5 --window 1

Display available command-line options:

    python security_monitor.py --help

Analyze the included sample log using its original year:

    python security_monitor.py --year 2026

## Sample Results

The simulated authentication log contains:

- Total login attempts: 10
- Successful logins: 4
- Failed logins: 6
- Security alerts: 1
- Suspicious IP address: 198.51.100.25
- Alert severity: HIGH

The program automatically generates a timestamped CSV report
inside the reports directory.

## Automated Testing

Run the automated unit tests:

    python -m unittest discover -s tests -v

Testing includes:

1. Total authentication events
2. Successful login detection
3. Failed login detection
4. Potential brute-force detection
5. Suspicious IP identification
6. Configurable detection thresholds
7. Time-window boundary validation
8. Alert severity validation
9. Empty event handling

All nine automated tests passed during project development.

## AI-Assisted Development

ChatGPT was used to assist with:

- Project planning and organization
- Python code development
- Command-line instructions
- Troubleshooting environment and file path errors
- Developing automated unit tests
- Technical documentation

The generated code was executed and tested in the local
development environment to verify its functionality.

## Security and Ethical Considerations

This project is intended for defensive cybersecurity,
educational purposes, and authorized security monitoring.

The included authentication logs are simulated and use IP
addresses reserved for documentation and testing.

No real credentials, API keys, or confidential information
are included.

## Current Limitations

The program analyzes static SSH password authentication logs.
It does not continuously monitor live network traffic.

The detection rules identify potential suspicious activity,
but alerts require further investigation to confirm an attack.

## Future Improvements

- Real-time log monitoring
- Email security notifications
- Windows Event Log integration
- MITRE ATT&CK technique mapping
- Interactive security dashboards
- Additional threat detection rules
- SIEM integration

## Course Information

National University
CYB 333 - Security Automation
December 2026
