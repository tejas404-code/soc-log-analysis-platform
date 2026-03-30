from __future__ import annotations

from pathlib import Path
import json
import pandas as pd
import matplotlib.pyplot as plt


class DashboardGenerator:
    def __init__(
        self,
        base_dir: str | Path,
        auth_df: pd.DataFrame,
        web_df: pd.DataFrame,
        alerts: list[dict],
    ) -> None:
        self.base_dir = Path(base_dir)
        self.auth_df = auth_df.copy()
        self.web_df = web_df.copy()
        self.alerts = alerts
        self.data_dir = self.base_dir / "data"
        self.dashboard_dir = self.base_dir / "dashboards"
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.dashboard_dir.mkdir(parents=True, exist_ok=True)

    def export_sample_data(self) -> None:
        auth_export = self.auth_df.copy()
        web_export = self.web_df.copy()
        if not auth_export.empty:
            auth_export["timestamp"] = auth_export["timestamp"].astype(str)
            auth_export.to_csv(self.data_dir / "parsed_auth_logs.csv", index=False)
        if not web_export.empty:
            web_export["timestamp"] = web_export["timestamp"].astype(str)
            web_export.to_csv(self.data_dir / "parsed_web_logs.csv", index=False)

        summary = {
            "total_auth_events": int(len(self.auth_df)),
            "failed_logins": int((self.auth_df.get("event") == "login_failed").sum()) if not self.auth_df.empty else 0,
            "successful_logins": int((self.auth_df.get("event") == "login_success").sum()) if not self.auth_df.empty else 0,
            "total_web_requests": int(len(self.web_df)),
            "unique_source_ips": int(pd.concat([
                self.auth_df[["ip"]] if not self.auth_df.empty else pd.DataFrame(columns=["ip"]),
                self.web_df[["ip"]] if not self.web_df.empty else pd.DataFrame(columns=["ip"]),
            ])["ip"].nunique()),
            "generated_alerts": int(len(self.alerts)),
        }
        (self.data_dir / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")

    def build_dashboard_tables(self) -> dict[str, pd.DataFrame]:
        auth_failures = (
            self.auth_df[self.auth_df["event"] == "login_failed"].groupby("ip").size().reset_index(name="failed_logins")
            if not self.auth_df.empty else pd.DataFrame(columns=["ip", "failed_logins"])
        )
        request_counts = (
            self.web_df.groupby("ip").size().reset_index(name="web_requests")
            if not self.web_df.empty else pd.DataFrame(columns=["ip", "web_requests"])
        )
        path_counts = (
            self.web_df.groupby("path").size().reset_index(name="request_count").sort_values("request_count", ascending=False)
            if not self.web_df.empty else pd.DataFrame(columns=["path", "request_count"])
        )
        status_counts = (
            self.web_df.groupby("status").size().reset_index(name="count").sort_values("count", ascending=False)
            if not self.web_df.empty else pd.DataFrame(columns=["status", "count"])
        )
        severity_counts = pd.DataFrame(self.alerts).groupby("severity").size().reset_index(name="count") if self.alerts else pd.DataFrame(columns=["severity", "count"])

        tables = {
            "auth_failures_by_ip": auth_failures.sort_values("failed_logins", ascending=False),
            "web_requests_by_ip": request_counts.sort_values("web_requests", ascending=False),
            "top_paths": path_counts,
            "http_status_counts": status_counts,
            "alert_severity_counts": severity_counts,
        }
        for name, df in tables.items():
            df.to_csv(self.dashboard_dir / f"{name}.csv", index=False)
        return tables

    def generate_chart(self, df: pd.DataFrame, x_col: str, y_col: str, title: str, out_name: str, max_rows: int = 10) -> None:
        if df.empty:
            return
        plot_df = df.head(max_rows)
        plt.figure(figsize=(10, 5))
        plt.bar(plot_df[x_col].astype(str), plot_df[y_col])
        plt.title(title)
        plt.xticks(rotation=35, ha="right")
        plt.tight_layout()
        plt.savefig(self.dashboard_dir / out_name)
        plt.close()

    def build_html_dashboard(self, tables: dict[str, pd.DataFrame]) -> None:
        def table_html(df: pd.DataFrame) -> str:
            if df.empty:
                return "<p>No data available.</p>"
            return df.to_html(index=False, classes="table", border=0)

        summary = json.loads((self.data_dir / "summary.json").read_text(encoding="utf-8"))
        html = f"""<!DOCTYPE html>
<html lang='en'>
<head>
  <meta charset='UTF-8'>
  <meta name='viewport' content='width=device-width, initial-scale=1.0'>
  <title>Security Dashboard</title>
  <style>
    body {{ font-family: Arial, sans-serif; margin: 24px; background: #f7f9fc; color: #222; }}
    h1, h2 {{ color: #153b66; }}
    .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 16px; margin-bottom: 24px; }}
    .card {{ background: white; border-radius: 10px; padding: 16px; box-shadow: 0 2px 8px rgba(0,0,0,0.08); }}
    .table {{ border-collapse: collapse; width: 100%; background: white; }}
    .table th, .table td {{ border: 1px solid #d7deea; padding: 8px; text-align: left; }}
    .table th {{ background: #eef4fb; }}
    img {{ max-width: 100%; background: white; padding: 10px; border-radius: 10px; box-shadow: 0 2px 8px rgba(0,0,0,0.08); }}
    .section {{ margin-bottom: 30px; }}
    code {{ background: #eef4fb; padding: 2px 6px; border-radius: 4px; }}
  </style>
</head>
<body>
  <h1>AI-Driven Security Monitoring Dashboard</h1>
  <p>This dashboard was generated from the sample authentication and web logs included in the project.</p>

  <div class='grid'>
    <div class='card'><h2>Total Auth Events</h2><p>{summary['total_auth_events']}</p></div>
    <div class='card'><h2>Failed Logins</h2><p>{summary['failed_logins']}</p></div>
    <div class='card'><h2>Total Web Requests</h2><p>{summary['total_web_requests']}</p></div>
    <div class='card'><h2>Unique Source IPs</h2><p>{summary['unique_source_ips']}</p></div>
    <div class='card'><h2>Generated Alerts</h2><p>{summary['generated_alerts']}</p></div>
  </div>

  <div class='section'>
    <h2>Charts</h2>
    <p>Open the PNG files in the <code>dashboards/</code> folder if GitHub preview does not render them inline.</p>
    <p><img src='failed_logins_by_ip.png' alt='Failed logins by IP chart'></p>
    <p><img src='web_requests_by_ip.png' alt='Web requests by IP chart'></p>
    <p><img src='top_paths.png' alt='Top requested paths chart'></p>
  </div>

  <div class='section'>
    <h2>Failed Logins by IP</h2>
    {table_html(tables['auth_failures_by_ip'])}
  </div>
  <div class='section'>
    <h2>Web Requests by IP</h2>
    {table_html(tables['web_requests_by_ip'])}
  </div>
  <div class='section'>
    <h2>Top Requested Paths</h2>
    {table_html(tables['top_paths'])}
  </div>
  <div class='section'>
    <h2>HTTP Status Counts</h2>
    {table_html(tables['http_status_counts'])}
  </div>
  <div class='section'>
    <h2>Alert Severity Counts</h2>
    {table_html(tables['alert_severity_counts'])}
  </div>
</body>
</html>
"""
        (self.dashboard_dir / "security_dashboard.html").write_text(html, encoding="utf-8")

    def generate(self) -> None:
        self.export_sample_data()
        tables = self.build_dashboard_tables()
        self.generate_chart(tables["auth_failures_by_ip"], "ip", "failed_logins", "Failed Logins by IP", "failed_logins_by_ip.png")
        self.generate_chart(tables["web_requests_by_ip"], "ip", "web_requests", "Web Requests by IP", "web_requests_by_ip.png")
        self.generate_chart(tables["top_paths"], "path", "request_count", "Top Requested Paths", "top_paths.png")
        self.build_html_dashboard(tables)
        readme = """# Dashboard Assets\n\nThis folder contains recruiter-friendly dashboard outputs generated from the sample security logs in this project.\n\n## Included Files\n- `security_dashboard.html`: static HTML dashboard with KPI cards, tables, and chart references\n- `failed_logins_by_ip.png`: bar chart of failed login counts\n- `web_requests_by_ip.png`: bar chart of request volume by IP\n- `top_paths.png`: bar chart of most requested paths\n- `*.csv`: dashboard source tables for GitHub preview\n\nThese assets make the project easier to demo in interviews and on GitHub.\n"""
        (self.dashboard_dir / "README.md").write_text(readme, encoding="utf-8")
