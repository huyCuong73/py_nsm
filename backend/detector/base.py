"""
BaseDetector - Lớp cơ sở cho tất cả các detector

Mọi detector phải kế thừa lớp này và implement phương thức analyze().
"""

import time
from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional
from enum import Enum


class Severity(Enum):
    """Mức độ nghiêm trọng của cảnh báo."""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Alert:
    """Đối tượng cảnh báo bảo mật."""

    def __init__(
        self,
        detector_name: str,
        severity: Severity,
        message: str,
        src_ip: str = "",
        dst_ip: str = "",
        details: Optional[Dict[str, Any]] = None,
    ):
        self.timestamp = time.time()
        self.detector_name = detector_name
        self.severity = severity
        self.message = message
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.details = details or {}

    def to_dict(self) -> Dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "detector": self.detector_name,
            "severity": self.severity.value,
            "message": self.message,
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "details": self.details,
        }

    def __str__(self) -> str:
        severity_emoji = {
            Severity.LOW: "ℹ️",
            Severity.MEDIUM: "⚠️",
            Severity.HIGH: "🔶",
            Severity.CRITICAL: "🚨",
        }
        emoji = severity_emoji.get(self.severity, "❓")
        return (
            f"{emoji} [{self.severity.value.upper()}] {self.detector_name}: "
            f"{self.message} (src={self.src_ip}, dst={self.dst_ip})"
        )


class BaseDetector(ABC):
    """
    Lớp cơ sở cho tất cả các detector.

    Mỗi detector phải implement:
    - analyze(packet, packet_info): Phân tích gói tin và trả về Alert nếu phát hiện mối đe dọa
    - name: Tên của detector
    """

    def __init__(self):
        self.alerts: List[Alert] = []
        self.enabled = True

    @property
    @abstractmethod
    def name(self) -> str:
        """Tên của detector."""
        pass

    @abstractmethod
    def analyze(self, packet, packet_info: Dict[str, Any]) -> Optional[Alert]:
        """
        Phân tích gói tin.

        Args:
            packet: Gói tin Scapy gốc
            packet_info: Thông tin đã phân tích từ ProtocolAnalyzer

        Returns:
            Alert nếu phát hiện mối đe dọa, None nếu bình thường
        """
        pass

    def _create_alert(
        self,
        severity: Severity,
        message: str,
        src_ip: str = "",
        dst_ip: str = "",
        details: Optional[Dict[str, Any]] = None,
    ) -> Alert:
        """Helper tạo Alert và lưu vào lịch sử."""
        alert = Alert(
            detector_name=self.name,
            severity=severity,
            message=message,
            src_ip=src_ip,
            dst_ip=dst_ip,
            details=details,
        )
        self.alerts.append(alert)
        return alert

    def get_stats(self) -> Dict[str, Any]:
        """Trả về thống kê detector."""
        return {
            "name": self.name,
            "enabled": self.enabled,
            "total_alerts": len(self.alerts),
            "alerts_by_severity": {
                s.value: len([a for a in self.alerts if a.severity == s])
                for s in Severity
            },
        }
