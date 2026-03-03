"""
PortScanDetector - Phát hiện quét cổng (Port Scanning)

Phát hiện khi một IP gửi gói tin TCP SYN đến nhiều port khác nhau
trên cùng một đích trong khoảng thời gian ngắn.
"""

import time
from collections import defaultdict
from typing import Any, Dict, Optional

from scapy.all import TCP

from detector.base import BaseDetector, Alert, Severity


class PortScanDetector(BaseDetector):
    """Phát hiện quét cổng dựa trên tracking SYN packets."""

    def __init__(
        self,
        max_ports_per_minute: int = 20,
        window_seconds: int = 60,
    ):
        super().__init__()
        self.max_ports = max_ports_per_minute
        self.window = window_seconds

        # Tracking: {src_ip: {dst_ip: [(port, timestamp)]}}
        self._connections: Dict[str, Dict[str, list]] = defaultdict(lambda: defaultdict(list))
        # Tránh alert liên tục cho cùng 1 IP
        self._alerted: Dict[str, float] = {}

    @property
    def name(self) -> str:
        return "Port Scan Detector"

    def analyze(self, packet, packet_info: Dict[str, Any]) -> Optional[Alert]:
        """Phân tích gói tin TCP SYN để phát hiện port scan."""
        if not packet.haslayer(TCP):
            return None

        # Chỉ quan tâm gói SYN (không phải SYN-ACK)
        tcp = packet[TCP]
        if tcp.flags != 0x02:  # SYN only
            return None

        src_ip = packet_info.get("src_ip", "")
        dst_ip = packet_info.get("dst_ip", "")
        dst_port = packet_info.get("dst_port", 0)

        if not src_ip or not dst_ip:
            return None

        now = time.time()

        # Ghi nhận kết nối
        self._connections[src_ip][dst_ip].append((dst_port, now))

        # Dọn dẹp entry cũ
        self._connections[src_ip][dst_ip] = [
            (port, ts) for port, ts in self._connections[src_ip][dst_ip]
            if now - ts <= self.window
        ]

        # Đếm số port unique trong window
        unique_ports = set(
            port for port, ts in self._connections[src_ip][dst_ip]
        )

        if len(unique_ports) >= self.max_ports:
            # Kiểm tra đã alert gần đây chưa (cooldown 60s)
            alert_key = f"{src_ip}->{dst_ip}"
            if alert_key in self._alerted and now - self._alerted[alert_key] < 60:
                return None

            self._alerted[alert_key] = now

            return self._create_alert(
                severity=Severity.HIGH,
                message=(
                    f"Port Scan detected: {src_ip} đã quét {len(unique_ports)} ports "
                    f"trên {dst_ip} trong {self.window}s"
                ),
                src_ip=src_ip,
                dst_ip=dst_ip,
                details={
                    "unique_ports": len(unique_ports),
                    "ports_sample": sorted(list(unique_ports))[:20],
                    "window_seconds": self.window,
                },
            )

        return None
