from __future__ import annotations

from datetime import datetime, UTC
from pathlib import Path
import json
from typing import Any


class AlertSystem:
    def __init__(self, output_path: str | Path) -> None:
        self.output_path = Path(output_path)

    def save_alerts(self, alerts: list[dict[str, Any]]) -> None:
        payload = {
            "generated_at": datetime.now(UTC).isoformat(),
            "alert_count": len(alerts),
            "alerts": alerts,
        }
        self.output_path.parent.mkdir(parents=True, exist_ok=True)
        with self.output_path.open("w", encoding="utf-8") as file:
            json.dump(payload, file, indent=2)

    def print_alerts(self, alerts: list[dict[str, Any]]) -> None:
        if not alerts:
            print("No alerts detected.")
            return

        print("\n=== SECURITY ALERTS ===")
        for idx, alert in enumerate(alerts, start=1):
            print(f"[{idx}] {alert['severity'].upper()} | {alert['type']} | IP: {alert['ip']}")
            print(f"    {alert['details']}")
