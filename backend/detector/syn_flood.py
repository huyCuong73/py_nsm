"""
SynFloodDetector - Phát hiện tấn công SYN Flood (DoS/DDoS)

Phát hiện khi có lượng lớn gói SYN đổ về mà không hoàn tất
bắt tay 3 bước (3-way handshake).
"""

import time
from collections import defaultdict
from typing import Any, Dict, Optional

from scapy.all import TCP

from detector.base import BaseDetector, Alert, Severity


class SynFloodDetector(BaseDetector):
    """Phát hiện SYN Flood dựa trên tỉ lệ SYN/SYN-ACK."""

    def __init__(
        self,
        max_syn_per_second: int = 100,
        window_seconds: int = 10,
    ):
        super().__init__()
        self.max_syn = max_syn_per_second
        self.window = window_seconds

        # Tracking SYN packets: {dst_ip: [timestamp]}
        self._syn_count: Dict[str, list] = defaultdict(list)
        # Tracking SYN-ACK (hoàn tất handshake): {dst_ip: [timestamp]}
        self._synack_count: Dict[str, list] = defaultdict(list)
        # Cooldown
        self._alerted: Dict[str, float] = {}

    @property
    def name(self) -> str:
        return "SYN Flood Detector"

    def analyze(self, packet, packet_info: Dict[str, Any]) -> Optional[Alert]:
        """Phân tích gói TCP để phát hiện SYN Flood."""
        if not packet.haslayer(TCP):
            return None

        tcp = packet[TCP]
        src_ip = packet_info.get("src_ip", "")
        dst_ip = packet_info.get("dst_ip", "")

        if not src_ip or not dst_ip:
            return None

        now = time.time()

        # SYN packet (không phải SYN-ACK)
        if tcp.flags == 0x02:
            self._syn_count[dst_ip].append(now)
            # Dọn dẹp entry cũ
            self._syn_count[dst_ip] = [
                t for t in self._syn_count[dst_ip] if now - t <= self.window
            ]

        # SYN-ACK packet
        elif tcp.flags == 0x12:
            self._synack_count[dst_ip].append(now)
            self._synack_count[dst_ip] = [
                t for t in self._synack_count[dst_ip] if now - t <= self.window
            ]
            return None

        # Kiểm tra ngưỡng
        syn_rate = len(self._syn_count.get(dst_ip, []))
        total_syn_per_sec = syn_rate / self.window if self.window > 0 else 0

        if total_syn_per_sec >= self.max_syn:
            # Cooldown
            if dst_ip in self._alerted and now - self._alerted[dst_ip] < 30:
                return None

            self._alerted[dst_ip] = now

            # Tính tỉ lệ SYN/SYN-ACK
            synack_count = len(self._synack_count.get(dst_ip, []))
            ratio = syn_rate / max(synack_count, 1)

            return self._create_alert(
                severity=Severity.CRITICAL,
                message=(
                    f"SYN Flood detected: {dst_ip} nhận {total_syn_per_sec:.0f} SYN/s "
                    f"(ngưỡng: {self.max_syn}/s), tỉ lệ SYN/SYN-ACK = {ratio:.1f}"
                ),
                src_ip="multiple",
                dst_ip=dst_ip,
                details={
                    "syn_count": syn_rate,
                    "synack_count": synack_count,
                    "syn_per_second": round(total_syn_per_sec, 2),
                    "syn_synack_ratio": round(ratio, 2),
                    "window_seconds": self.window,
                },
            )

        return None
