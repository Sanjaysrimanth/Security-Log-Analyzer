# Security Log Analyzer & Threat Detection

A local Python + Streamlit application for parsing Linux SSH authentication logs and highlighting suspicious authentication patterns. It is a student defensive-monitoring project, not a production SIEM.

## Features
- Parses supported OpenSSH `Accepted`, `Failed password`, and `Invalid user` records.
- Supports traditional syslog timestamps (assumes current year) and ISO-8601 timestamps.
- Validates IPv4/IPv6 addresses and ignores unrelated or malformed records.
- Heuristic detections: repeated failures from one IP, one IP targeting multiple usernames, and successful login after repeated failures.
- Configurable thresholds/time windows, event and findings tables, evidence inspection, CSV export.
- Included synthetic sample data uses documentation-reserved IP ranges.
- Uploaded logs are processed locally; no external API calls, network scans, or automatic blocking.

## Requirements
- macOS with Python 3.10+
- Internet access only to install Python packages

## Setup
```bash
cd Security-Log-Analyzer
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
```

## Run tests
```bash
python -m unittest discover -s tests -v
```

## Start dashboard
```bash
streamlit run app.py
```
Streamlit prints a local URL (usually http://localhost:8501). The included sample is loaded by default. Upload a `.log` or `.txt` file to analyze another dataset. The upload limit is 10 MB.

## Detection rules
- **Brute-force pattern (HIGH):** at least the configured number of failed attempts from the same source IP within the selected sliding time window.
- **Password-spraying pattern (MEDIUM):** failed attempts from one source IP covering at least the configured number of distinct usernames within the selected sliding window.
- **Successful login after repeated failures (HIGH):** a successful login from an IP with at least the configured number of failures in the preceding lookback period. This is a signal to investigate, not proof of account compromise.

## Limitations / false positives
These are simple heuristics, not a SIEM or definitive incident-response system. NAT, shared gateways, admin automation, incomplete/rotated logs, and benign user mistakes can produce alerts. Traditional syslog timestamps omit the year; the parser uses the current year unless a year is supplied in code. It currently targets common OpenSSH authentication message formats, not every Linux distribution or PAM configuration. Duplicate identical input lines are de-duplicated.

## Project layout
```text
Security-Log-Analyzer/
├── analyzer.py
├── app.py
├── requirements.txt
├── README.md
├── LICENSE
├── .gitignore
├── sample_logs/auth.log
└── tests/test_analyzer.py
```

## GitHub
Create an empty GitHub repository named `security-log-analyzer`, then:
```bash
git init
git add .
git commit -m "Build security log analyzer and threat detection dashboard"
git branch -M main
git remote add origin https://github.com/YOUR-USERNAME/security-log-analyzer.git
git push -u origin main
```
Replace `YOUR-USERNAME` with your GitHub username. Do not commit real production authentication logs; use synthetic or sanitized data only.
