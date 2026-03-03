"""
Logger - Ghi log cảnh báo bảo mật ra file và console

Hỗ trợ:
- Ghi log ra file với rotation (tránh file quá lớn)
- Hiển thị cảnh báo trên console với màu sắc (rich)
- Ghi lại toàn bộ lịch sử alert
"""

import os
import time
from datetime import datetime
from typing import Any, Dict, List, Optional

from rich.console import Console
from rich.table import Table
from rich.text import Text

from detector.base import Alert, Severity


class AlertLogger:
    """Ghi log và hiển thị cảnh báo bảo mật."""

    SEVERITY_COLORS = {
        Severity.LOW: "cyan",
        Severity.MEDIUM: "yellow",
        Severity.HIGH: "dark_orange",
        Severity.CRITICAL: "bold red",
    }

    SEVERITY_EMOJI = {
        Severity.LOW: "ℹ️ ",
        Severity.MEDIUM: "⚠️ ",
        Severity.HIGH: "🔶",
        Severity.CRITICAL: "🚨",
    }

    def __init__(
        self,
        log_file: str = "logs/alerts.log",
        console_output: bool = True,
    ):
        self.log_file = log_file
        self.console_output = console_output
        self.console = Console()
        self.alert_history: List[Alert] = []

        # Tạo thư mục log
        log_dir = os.path.dirname(log_file)
        if log_dir:
            os.makedirs(log_dir, exist_ok=True)

    def log_alert(self, alert: Alert) -> None:
        """Ghi nhận một cảnh báo."""
        self.alert_history.append(alert)

        # Ghi ra file
        self._write_to_file(alert)

        # Hiển thị trên console
        if self.console_output:
            self._print_to_console(alert)

    def _write_to_file(self, alert: Alert) -> None:
        """Ghi alert vào file log."""
        try:
            timestamp = datetime.fromtimestamp(alert.timestamp).strftime(
                "%Y-%m-%d %H:%M:%S"
            )
            line = (
                f"[{timestamp}] [{alert.severity.value.upper()}] "
                f"[{alert.detector_name}] {alert.message} "
                f"| src={alert.src_ip} dst={alert.dst_ip}"
            )
            if alert.details:
                line += f" | details={alert.details}"
            line += "\n"

            with open(self.log_file, "a", encoding="utf-8") as f:
                f.write(line)
        except Exception as e:
            print(f"[!] Error writing to log file: {e}")

    def _print_to_console(self, alert: Alert) -> None:
        """Hiển thị alert trên console với màu sắc."""
        color = self.SEVERITY_COLORS.get(alert.severity, "white")
        emoji = self.SEVERITY_EMOJI.get(alert.severity, "❓")
        timestamp = datetime.fromtimestamp(alert.timestamp).strftime("%H:%M:%S")

        text = Text()
        text.append(f"{emoji} ", style="bold")
        text.append(f"[{timestamp}] ", style="dim")
        text.append(f"[{alert.severity.value.upper()}] ", style=f"bold {color}")
        text.append(f"{alert.detector_name}: ", style="bold")
        text.append(alert.message, style=color)

        if alert.src_ip:
            text.append(f" (src={alert.src_ip}", style="dim")
            if alert.dst_ip:
                text.append(f", dst={alert.dst_ip}", style="dim")
            text.append(")", style="dim")

        self.console.print(text)

    def log_packet(self, packet_info: Dict[str, Any]) -> None:
        """Hiển thị thông tin gói tin trên console."""
        if not self.console_output:
            return

        summary = packet_info.get("summary", "")
        direction = packet_info.get("direction", "")

        direction_colors = {
            "inbound": "green",
            "outbound": "blue",
            "internal": "cyan",
            "external": "yellow",
        }
        color = direction_colors.get(direction, "white")

        text = Text()
        text.append(f"  {packet_info.get('timestamp', '')}", style="dim")
        text.append(f" [{direction:>8}] ", style=f"bold {color}")
        text.append(summary, style="white")

        self.console.print(text)

    def print_summary(self) -> None:
        """Hiển thị bảng tổng kết các cảnh báo."""
        table = Table(title="📊 Alert Summary", show_lines=True)
        table.add_column("Severity", style="bold")
        table.add_column("Count", justify="right")
        table.add_column("Detectors", style="dim")

        severity_counts = {}
        for alert in self.alert_history:
            key = alert.severity.value
            if key not in severity_counts:
                severity_counts[key] = {"count": 0, "detectors": set()}
            severity_counts[key]["count"] += 1
            severity_counts[key]["detectors"].add(alert.detector_name)

        for severity in ["critical", "high", "medium", "low"]:
            if severity in severity_counts:
                data = severity_counts[severity]
                color = {
                    "critical": "red",
                    "high": "dark_orange",
                    "medium": "yellow",
                    "low": "cyan",
                }.get(severity, "white")
                table.add_row(
                    f"[{color}]{severity.upper()}[/{color}]",
                    str(data["count"]),
                    ", ".join(data["detectors"]),
                )

        self.console.print()
        self.console.print(table)
        self.console.print(f"\n  Total alerts: {len(self.alert_history)}")
