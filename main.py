from __future__ import annotations

from collections import Counter
from pathlib import Path

from alert_system import AlertSystem
from anomaly_detector import AnomalyDetector
from dashboard_generator import DashboardGenerator
from log_collector import LogCollector


BASE_DIR = Path(__file__).resolve().parent.parent
AUTH_LOG = BASE_DIR / "logs" / "auth.log"
WEB_LOG = BASE_DIR / "logs" / "web_access.log"
ALERTS_JSON = BASE_DIR / "data" / "alerts.json"
REPORT_MD = BASE_DIR / "reports" / "incident_report.md"


def generate_report(alerts: list[dict]) -> None:
    severity_counts = Counter(alert["severity"] for alert in alerts)
    top_ips = Counter(alert["ip"] for alert in alerts)

    lines = [
        "# Incident Report",
        "",
        "## Executive Summary",
        f"A total of **{len(alerts)}** security alerts were generated from simulated authentication and web traffic logs.",
        "The activity indicates possible brute-force attempts, suspicious access to sensitive paths, and anomalous behavior from repeat source IPs.",
        "",
        "## Severity Breakdown",
        f"- High: {severity_counts.get('high', 0)}",
        f"- Medium: {severity_counts.get('medium', 0)}",
        f"- Low: {severity_counts.get('low', 0)}",
        "",
        "## Most Active Suspicious IPs",
    ]

    if top_ips:
        for ip, count in top_ips.most_common(5):
            lines.append(f"- {ip}: {count} alert(s)")
    else:
        lines.append("- No suspicious IPs found")

    lines.extend(["", "## Alert Details"])

    for idx, alert in enumerate(alerts, start=1):
        lines.extend(
            [
                f"### Alert {idx}",
                f"- Type: {alert['type']}",
                f"- Severity: {alert['severity']}",
                f"- IP: {alert['ip']}",
                f"- Details: {alert['details']}",
                "",
            ]
        )

    lines.extend(
        [
            "## Recommendations",
            "- Block or rate-limit repeated failed login sources",
            "- Review authentication controls and MFA enforcement",
            "- Monitor and restrict access to sensitive paths such as /admin and /.env",
            "- Enrich alerts with threat intelligence feeds such as VirusTotal or AbuseIPDB",
            "- Forward logs to a SIEM such as ELK or Splunk for continuous monitoring",
        ]
    )

    REPORT_MD.parent.mkdir(parents=True, exist_ok=True)
    REPORT_MD.write_text("\n".join(lines), encoding="utf-8")


def main() -> None:
    collector = LogCollector(AUTH_LOG, WEB_LOG)
    logs = collector.collect()

    detector = AnomalyDetector(logs.auth_df, logs.web_df)
    results = detector.run()

    alert_system = AlertSystem(ALERTS_JSON)
    alert_system.save_alerts(results.alerts)
    alert_system.print_alerts(results.alerts)

    generate_report(results.alerts)

    dashboard_generator = DashboardGenerator(BASE_DIR, logs.auth_df, logs.web_df, results.alerts)
    dashboard_generator.generate()

    print(f"\nSaved alerts to: {ALERTS_JSON}")
    print(f"Saved report to: {REPORT_MD}")
    print(f"Saved dashboard assets to: {BASE_DIR / 'dashboards'}")
    print(f"Saved exported sample data to: {BASE_DIR / 'data'}")


if __name__ == "__main__":
    main()
