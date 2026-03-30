from __future__ import annotations

from dataclasses import dataclass
from typing import Any
import pandas as pd


SENSITIVE_PATHS = {"/admin", "/wp-login.php", "/.env", "/backup.zip", "/login"}


@dataclass
class DetectionResult:
    alerts: list[dict[str, Any]]


class AnomalyDetector:
    def __init__(self, auth_df: pd.DataFrame, web_df: pd.DataFrame) -> None:
        self.auth_df = auth_df.copy()
        self.web_df = web_df.copy()

    def detect_failed_logins(self, threshold: int = 3) -> list[dict[str, Any]]:
        failed = self.auth_df[self.auth_df["event"] == "login_failed"]
        if failed.empty:
            return []

        grouped = failed.groupby("ip").size().reset_index(name="failed_count")
        alerts: list[dict[str, Any]] = []
        for _, row in grouped.iterrows():
            if int(row["failed_count"]) >= threshold:
                alerts.append(
                    {
                        "type": "brute_force_suspected",
                        "severity": "high",
                        "ip": row["ip"],
                        "details": f"Detected {int(row['failed_count'])} failed login attempts from a single IP.",
                    }
                )
        return alerts

    def detect_sensitive_path_access(self) -> list[dict[str, Any]]:
        if self.web_df.empty:
            return []

        suspicious = self.web_df[self.web_df["path"].isin(SENSITIVE_PATHS)]
        alerts: list[dict[str, Any]] = []
        for _, row in suspicious.iterrows():
            if row["path"] in {"/admin", "/wp-login.php", "/.env", "/backup.zip"}:
                alerts.append(
                    {
                        "type": "sensitive_path_access",
                        "severity": "medium",
                        "ip": row["ip"],
                        "details": f"Suspicious request to {row['path']} returned status {row['status']}.",
                    }
                )
        return alerts

    def detect_request_spikes(self, threshold: int = 5) -> list[dict[str, Any]]:
        if self.web_df.empty:
            return []

        grouped = self.web_df.groupby("ip").size().reset_index(name="request_count")
        alerts: list[dict[str, Any]] = []
        for _, row in grouped.iterrows():
            if int(row["request_count"]) >= threshold:
                alerts.append(
                    {
                        "type": "request_spike",
                        "severity": "medium",
                        "ip": row["ip"],
                        "details": f"Detected an unusual spike of {int(row['request_count'])} web requests from one IP.",
                    }
                )
        return alerts

    def simple_anomaly_scoring(self) -> list[dict[str, Any]]:
        """Simple analytics-based anomaly flagging without requiring a heavy model.

        Score formula:
        - failed login count * 2
        - sensitive path count * 3
        Score >= 8 triggers an anomaly alert.
        """
        failed = self.auth_df[self.auth_df["event"] == "login_failed"].groupby("ip").size().to_dict()
        sensitive = self.web_df[self.web_df["path"].isin(SENSITIVE_PATHS)].groupby("ip").size().to_dict()
        ips = set(failed) | set(sensitive)

        alerts: list[dict[str, Any]] = []
        for ip in ips:
            score = failed.get(ip, 0) * 2 + sensitive.get(ip, 0) * 3
            if score >= 8:
                alerts.append(
                    {
                        "type": "anomalous_activity",
                        "severity": "high",
                        "ip": ip,
                        "details": f"Anomaly score {score} exceeded threshold based on repeated failures and sensitive path access.",
                    }
                )
        return alerts

    def run(self) -> DetectionResult:
        alerts = []
        alerts.extend(self.detect_failed_logins())
        alerts.extend(self.detect_sensitive_path_access())
        alerts.extend(self.detect_request_spikes())
        alerts.extend(self.simple_anomaly_scoring())

        unique_alerts = []
        seen = set()
        for alert in alerts:
            key = (alert["type"], alert["ip"], alert["details"])
            if key not in seen:
                seen.add(key)
                unique_alerts.append(alert)

        return DetectionResult(alerts=unique_alerts)
