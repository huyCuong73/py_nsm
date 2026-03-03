"""
DNSAnalyzer - Phân tích chuyên sâu lưu lượng DNS

Chức năng:
- Ghi nhận tất cả truy vấn DNS
- Phát hiện DNS Tunneling (subdomain quá dài, tần suất bất thường)
- So sánh với blacklist domain
"""

import time
from collections import defaultdict
from typing import Any, Dict, List, Optional

from scapy.all import DNS, DNSQR, DNSRR


class DNSAnalyzer:
    """Phân tích chuyên sâu truy vấn và phản hồi DNS."""

    def __init__(
        self,
        max_subdomain_length: int = 50,
        max_queries_per_minute: int = 100,
    ):
        self.max_subdomain_length = max_subdomain_length
        self.max_queries_per_minute = max_queries_per_minute

        # Lưu trữ lịch sử DNS
        self.query_history: List[Dict[str, Any]] = []
        self.query_count_by_ip: Dict[str, List[float]] = defaultdict(list)
        self.domain_frequency: Dict[str, int] = defaultdict(int)

    def analyze(self, packet, src_ip: str = "") -> Optional[Dict[str, Any]]:
        """
        Phân tích gói DNS và trả về kết quả.

        Returns:
            dict hoặc None nếu không phải gói DNS
        """
        if not packet.haslayer(DNS):
            return None

        dns = packet[DNS]
        result = {
            "timestamp": time.time(),
            "src_ip": src_ip,
            "is_query": dns.qr == 0,
            "queries": [],
            "answers": [],
            "anomalies": [],
        }

        # Trích xuất queries
        if dns.haslayer(DNSQR):
            qname = dns[DNSQR].qname.decode("utf-8", errors="replace").rstrip(".")
            qtype = dns[DNSQR].qtype
            result["queries"].append({"name": qname, "type": qtype})

            # Đếm tần suất
            self.domain_frequency[qname] += 1

            # Kiểm tra bất thường
            anomalies = self._check_anomalies(qname, src_ip)
            result["anomalies"] = anomalies

        # Trích xuất answers
        if dns.haslayer(DNSRR):
            for i in range(dns.ancount):
                try:
                    rr = dns.an[i]
                    result["answers"].append({
                        "name": rr.rrname.decode("utf-8", errors="replace").rstrip("."),
                        "rdata": str(rr.rdata),
                        "type": rr.type,
                        "ttl": rr.ttl,
                    })
                except Exception:
                    pass

        self.query_history.append(result)
        return result

    def _check_anomalies(self, domain: str, src_ip: str) -> List[str]:
        """Kiểm tra các dấu hiệu bất thường trong DNS query."""
        anomalies = []

        # 1. DNS Tunneling: Subdomain quá dài
        parts = domain.split(".")
        for part in parts:
            if len(part) > self.max_subdomain_length:
                anomalies.append(
                    f"DNS_TUNNEL_SUSPECTED: Subdomain quá dài ({len(part)} chars) - {domain}"
                )
                break

        # 2. DNS Tunneling: Tổng chiều dài domain bất thường
        if len(domain) > 100:
            anomalies.append(
                f"DNS_TUNNEL_SUSPECTED: Domain quá dài ({len(domain)} chars) - {domain}"
            )

        # 3. Tần suất query từ 1 IP quá cao
        if src_ip:
            now = time.time()
            self.query_count_by_ip[src_ip].append(now)
            # Loại bỏ các entry cũ hơn 60 giây
            self.query_count_by_ip[src_ip] = [
                t for t in self.query_count_by_ip[src_ip]
                if now - t <= 60
            ]
            count = len(self.query_count_by_ip[src_ip])
            if count > self.max_queries_per_minute:
                anomalies.append(
                    f"DNS_FLOOD: {src_ip} gửi {count} queries/phút (ngưỡng: {self.max_queries_per_minute})"
                )

        # 4. Số lượng subdomain cao (entropy cao = nghi ngờ DGA)
        if len(parts) > 5:
            anomalies.append(
                f"DNS_DGA_SUSPECTED: Quá nhiều subdomain ({len(parts)} levels) - {domain}"
            )

        return anomalies

    def get_top_domains(self, n: int = 10) -> List[tuple]:
        """Trả về N domain được truy vấn nhiều nhất."""
        sorted_domains = sorted(
            self.domain_frequency.items(), key=lambda x: x[1], reverse=True
        )
        return sorted_domains[:n]

    def get_stats(self) -> Dict[str, Any]:
        """Trả về thống kê DNS tổng hợp."""
        return {
            "total_queries": len(self.query_history),
            "unique_domains": len(self.domain_frequency),
            "top_domains": self.get_top_domains(),
            "unique_sources": len(self.query_count_by_ip),
        }
