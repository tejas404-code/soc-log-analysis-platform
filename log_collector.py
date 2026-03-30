from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import re
import pandas as pd


AUTH_PATTERN = re.compile(
    r"(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) "
    r"(?P<level>\w+) (?P<event>\w+) user=(?P<user>[^ ]+) ip=(?P<ip>[^ ]+)"
)

WEB_PATTERN = re.compile(
    r"(?P<timestamp>\S+) (?P<ip>\S+) (?P<method>\S+) (?P<path>\S+) (?P<status>\d{3})"
)


@dataclass
class CollectedLogs:
    auth_df: pd.DataFrame
    web_df: pd.DataFrame


class LogCollector:
    def __init__(self, auth_log_path: str | Path, web_log_path: str | Path) -> None:
        self.auth_log_path = Path(auth_log_path)
        self.web_log_path = Path(web_log_path)

    def parse_auth_logs(self) -> pd.DataFrame:
        rows: list[dict] = []
        with self.auth_log_path.open("r", encoding="utf-8") as file:
            for line in file:
                match = AUTH_PATTERN.match(line.strip())
                if match:
                    row = match.groupdict()
                    row["timestamp"] = pd.to_datetime(row["timestamp"])
                    rows.append(row)
        return pd.DataFrame(rows)

    def parse_web_logs(self) -> pd.DataFrame:
        rows: list[dict] = []
        with self.web_log_path.open("r", encoding="utf-8") as file:
            for line in file:
                match = WEB_PATTERN.match(line.strip())
                if match:
                    row = match.groupdict()
                    row["timestamp"] = pd.to_datetime(row["timestamp"])
                    row["status"] = int(row["status"])
                    rows.append(row)
        return pd.DataFrame(rows)

    def collect(self) -> CollectedLogs:
        return CollectedLogs(
            auth_df=self.parse_auth_logs(),
            web_df=self.parse_web_logs(),
        )
