"""
Stats - Thống kê lưu lượng mạng

Thu thập và tổng hợp:
- Số gói tin theo protocol
- Top IP nguồn/đích
- Dung lượng truyền theo IP
- Thống kê theo thời gian
"""

import time
from collections import defaultdict
from typing import Any, Dict, List, Tuple

from utils.helpers import format_bytes


class TrafficStats:
    """Thu thập và tổng hợp thống kê lưu lượng mạng."""

    def __init__(self):
        self.start_time = time.time()
        self.total_packets = 0
        self.total_bytes = 0

        # Đếm theo protocol
        self.protocol_count: Dict[str, int] = defaultdict(int)
        self.protocol_bytes: Dict[str, int] = defaultdict(int)

        # Đếm theo IP
        self.src_ip_count: Dict[str, int] = defaultdict(int)
        self.dst_ip_count: Dict[str, int] = defaultdict(int)
        self.src_ip_bytes: Dict[str, int] = defaultdict(int)
        self.dst_ip_bytes: Dict[str, int] = defaultdict(int)

        # Đếm theo port
        self.dst_port_count: Dict[int, int] = defaultdict(int)

        # Đếm theo direction
        self.direction_count: Dict[str, int] = defaultdict(int)

    def update(self, packet_info: Dict[str, Any]) -> None:
        """Cập nhật thống kê từ thông tin gói tin đã phân tích."""
        self.total_packets += 1
        pkt_len = packet_info.get("length", 0)
        self.total_bytes += pkt_len

        # Protocol
        proto = packet_info.get("app_protocol") or packet_info.get("protocol_name") or "Other"
        self.protocol_count[proto] += 1
        self.protocol_bytes[proto] += pkt_len

        # IP
        src_ip = packet_info.get("src_ip", "")
        dst_ip = packet_info.get("dst_ip", "")
        if src_ip:
            self.src_ip_count[src_ip] += 1
            self.src_ip_bytes[src_ip] += pkt_len
        if dst_ip:
            self.dst_ip_count[dst_ip] += 1
            self.dst_ip_bytes[dst_ip] += pkt_len

        # Port
        dst_port = packet_info.get("dst_port")
        if dst_port:
            self.dst_port_count[dst_port] += 1

        # Direction
        direction = packet_info.get("direction", "unknown")
        self.direction_count[direction] += 1

    def get_top_src_ips(self, n: int = 10) -> List[Tuple[str, int, int]]:
        """Top IP nguồn theo số gói tin. Returns [(ip, count, bytes)]."""
        sorted_ips = sorted(self.src_ip_count.items(), key=lambda x: x[1], reverse=True)
        return [
            (ip, count, self.src_ip_bytes.get(ip, 0))
            for ip, count in sorted_ips[:n]
        ]

    def get_top_dst_ips(self, n: int = 10) -> List[Tuple[str, int, int]]:
        """Top IP đích theo số gói tin."""
        sorted_ips = sorted(self.dst_ip_count.items(), key=lambda x: x[1], reverse=True)
        return [
            (ip, count, self.dst_ip_bytes.get(ip, 0))
            for ip, count in sorted_ips[:n]
        ]

    def get_top_ports(self, n: int = 10) -> List[Tuple[int, int]]:
        """Top port đích theo số gói tin."""
        return sorted(self.dst_port_count.items(), key=lambda x: x[1], reverse=True)[:n]

    def get_protocol_distribution(self) -> Dict[str, Dict[str, Any]]:
        """Phân bổ theo protocol."""
        result = {}
        for proto in self.protocol_count:
            result[proto] = {
                "count": self.protocol_count[proto],
                "bytes": self.protocol_bytes[proto],
                "bytes_human": format_bytes(self.protocol_bytes[proto]),
                "percentage": round(
                    self.protocol_count[proto] / max(self.total_packets, 1) * 100, 1
                ),
            }
        return dict(sorted(result.items(), key=lambda x: x[1]["count"], reverse=True))

    def get_summary(self) -> Dict[str, Any]:
        """Trả về tổng kết toàn bộ thống kê."""
        elapsed = time.time() - self.start_time
        return {
            "duration_seconds": round(elapsed, 2),
            "total_packets": self.total_packets,
            "total_bytes": self.total_bytes,
            "total_bytes_human": format_bytes(self.total_bytes),
            "packets_per_second": round(self.total_packets / max(elapsed, 1), 2),
            "bytes_per_second": format_bytes(int(self.total_bytes / max(elapsed, 1))),
            "unique_src_ips": len(self.src_ip_count),
            "unique_dst_ips": len(self.dst_ip_count),
            "protocols": self.get_protocol_distribution(),
            "direction": dict(self.direction_count),
        }
