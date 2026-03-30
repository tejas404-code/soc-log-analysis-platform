# AI-Driven Security Monitoring & Incident Response System

A GitHub-ready cybersecurity project that simulates a mini SOC workflow using Python, structured log parsing, rule-based detections, simple anomaly detection, alert generation, incident report creation, exported sample datasets, and dashboard assets.

This project is a strong fit for cybersecurity internship roles focused on security monitoring, incident response, vulnerability awareness, data-driven detection, and automation. It aligns well with responsibilities such as monitoring security alerts, analyzing trends and anomalies, documenting findings, and contributing to detection and response improvements.

## Features

- Parses authentication and web access logs
- Detects suspicious activity using rule-based logic
- Flags anomalies using a simple scoring model
- Generates alerts in JSON format
- Creates incident response reports in Markdown
- Exports parsed sample data to CSV and JSON
- Builds dashboard CSV tables, PNG charts, and a static HTML dashboard
- Includes sample logs for quick demo
- Easy to extend with SIEM, ELK, Splunk, APIs, or ML models

## Detection Use Cases

- Multiple failed logins from the same IP
- Requests to sensitive paths such as `/admin`, `/wp-login`, `.env`, and `/login`
- Large request spikes from a single IP
- Simple anomaly scoring based on repeated failures and sensitive path access

## Project Structure

```text
ai-security-monitoring/
├── dashboards/
│   ├── README.md
│   ├── alert_severity_counts.csv
│   ├── auth_failures_by_ip.csv
│   ├── failed_logins_by_ip.png
│   ├── http_status_counts.csv
│   ├── security_dashboard.html
│   ├── top_paths.csv
│   ├── top_paths.png
│   ├── web_requests_by_ip.csv
│   └── web_requests_by_ip.png
├── data/
│   ├── alerts.json
│   ├── parsed_auth_logs.csv
│   ├── parsed_web_logs.csv
│   └── summary.json
├── logs/
│   ├── auth.log
│   └── web_access.log
├── reports/
│   └── incident_report.md
├── scripts/
│   ├── alert_system.py
│   ├── anomaly_detector.py
│   ├── dashboard_generator.py
│   ├── log_collector.py
│   └── main.py
├── requirements.txt
└── README.md
```

## Tech Stack

- Python 3.10+
- pandas
- matplotlib
- scikit-learn (optional for future expansion)

## How to Run

### 1. Clone the repository

```bash
git clone https://github.com/yourusername/ai-security-monitoring.git
cd ai-security-monitoring
```

### 2. Create a virtual environment

```bash
python -m venv venv
source venv/bin/activate
```

On Windows:

```powershell
venv\Scripts\activate
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

### 4. Run the project

```bash
python scripts/main.py
```

## Output

The project generates:

- `data/alerts.json` with triggered alerts
- `data/parsed_auth_logs.csv` with exported parsed auth events
- `data/parsed_web_logs.csv` with exported parsed web requests
- `data/summary.json` with project KPIs
- `reports/incident_report.md` with incident findings and recommendations
- `dashboards/security_dashboard.html` with a static dashboard view
- `dashboards/*.csv` and `dashboards/*.png` for GitHub-friendly previews

## Best Files to Show Recruiters

- `README.md`
- `dashboards/security_dashboard.html`
- `dashboards/failed_logins_by_ip.png`
- `reports/incident_report.md`
- `data/summary.json`

## Example Skills Demonstrated

- Security monitoring
- Incident response documentation
- Threat detection logic
- Python automation
- Log analysis
- Anomaly detection
- Reporting for technical and business audiences
- Basic dashboard generation and security analytics

## Resume Bullet You Can Use

Built an AI-driven security monitoring and incident response simulation in Python that parsed authentication and web logs, detected brute-force and suspicious web activity, generated structured alerts, exported dashboard-ready datasets, and produced incident reports to demonstrate SOC-style detection and response workflows.

## Future Enhancements

- Add ELK or Splunk integration
- Add Slack or email alerting
- Add VirusTotal or AbuseIPDB enrichment
- Map detections to MITRE ATT&CK
- Containerize with Docker
- Replace simple anomaly scoring with Isolation Forest

## Disclaimer

This project is for educational and defensive security learning only. It uses simulated logs and does not target real systems.
