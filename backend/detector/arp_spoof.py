"""
ArpSpoofDetector - Phát hiện tấn công ARP Spoofing

Phát hiện khi có 2 MAC address khác nhau tranh chấp cùng 1 IP,
dấu hiệu đặc trưng của ARP Spoofing / MITM attack.
"""

import time
from collections import defaultdict
from typing import Any, Dict, Optional

from scapy.all import ARP

from detector.base import BaseDetector, Alert, Severity


class ArpSpoofDetector(BaseDetector):
    """Phát hiện ARP Spoofing bằng cách theo dõi ARP table."""

    def __init__(self):
        super().__init__()
        # ARP table: {ip: (mac, last_seen)}
        self._arp_table: Dict[str, tuple] = {}
        # Lịch sử thay đổi: {ip: [(old_mac, new_mac, timestamp)]}
        self._changes: Dict[str, list] = defaultdict(list)
        # Cooldown
        self._alerted: Dict[str, float] = {}

    @property
    def name(self) -> str:
        return "ARP Spoof Detector"

    def analyze(self, packet, packet_info: Dict[str, Any]) -> Optional[Alert]:
        """Phân tích gói ARP để phát hiện spoofing."""
        if not packet.haslayer(ARP):
            return None

        arp = packet[ARP]

        # Chỉ quan tâm ARP Reply (op=2)
        if arp.op != 2:
            return None

        src_ip = arp.psrc
        src_mac = arp.hwsrc
        now = time.time()

        # Kiểm tra xem IP đã có trong ARP table chưa
        if src_ip in self._arp_table:
            old_mac, _ = self._arp_table[src_ip]

            if old_mac != src_mac:
                # MAC đã thay đổi cho cùng 1 IP → nghi ngờ spoofing!
                self._changes[src_ip].append((old_mac, src_mac, now))

                # Cooldown
                if src_ip in self._alerted and now - self._alerted[src_ip] < 30:
                    self._arp_table[src_ip] = (src_mac, now)
                    return None

                self._alerted[src_ip] = now

                alert = self._create_alert(
                    severity=Severity.CRITICAL,
                    message=(
                        f"ARP Spoofing detected: IP {src_ip} đổi MAC "
                        f"từ {old_mac} sang {src_mac}"
                    ),
                    src_ip=src_ip,
                    details={
                        "ip": src_ip,
                        "old_mac": old_mac,
                        "new_mac": src_mac,
                        "change_count": len(self._changes[src_ip]),
                    },
                )

                # Cập nhật MAC mới
                self._arp_table[src_ip] = (src_mac, now)
                return alert

        # Ghi nhận MAC cho IP
        self._arp_table[src_ip] = (src_mac, now)
        return None

    def get_arp_table(self) -> Dict[str, str]:
        """Trả về ARP table hiện tại {ip: mac}."""
        return {ip: mac for ip, (mac, _) in self._arp_table.items()}
