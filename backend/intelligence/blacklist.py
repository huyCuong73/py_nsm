"""
Blacklist - Tra cứu IP/Domain độc hại từ danh sách đen

Hỗ trợ:
- Load blacklist từ file text (mỗi dòng một IP/domain)
- Kiểm tra IP/domain nhanh qua set lookup (O(1))
"""

import os
from typing import Set


class BlacklistChecker:
    """Tra cứu IP và domain trong danh sách đen."""

    def __init__(
        self,
        ip_file: str = "data/blacklist_ips.txt",
        domain_file: str = "data/blacklist_domains.txt",
    ):
        self.blacklisted_ips: Set[str] = set()
        self.blacklisted_domains: Set[str] = set()

        self._load_file(ip_file, self.blacklisted_ips)
        self._load_file(domain_file, self.blacklisted_domains)

    def _load_file(self, filepath: str, target_set: Set[str]) -> None:
        """Load danh sách từ file text."""
        if not os.path.exists(filepath):
            return

        with open(filepath, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                # Bỏ qua comment và dòng trống
                if line and not line.startswith("#"):
                    target_set.add(line.lower())

    def is_ip_blacklisted(self, ip: str) -> bool:
        """Kiểm tra IP có trong blacklist không."""
        return ip.lower() in self.blacklisted_ips

    def is_domain_blacklisted(self, domain: str) -> bool:
        """Kiểm tra domain có trong blacklist không."""
        domain = domain.lower().rstrip(".")
        # Kiểm tra cả domain gốc và các subdomain
        parts = domain.split(".")
        for i in range(len(parts)):
            check = ".".join(parts[i:])
            if check in self.blacklisted_domains:
                return True
        return False

    def add_ip(self, ip: str) -> None:
        """Thêm IP vào blacklist runtime."""
        self.blacklisted_ips.add(ip.lower())

    def add_domain(self, domain: str) -> None:
        """Thêm domain vào blacklist runtime."""
        self.blacklisted_domains.add(domain.lower())

    @property
    def stats(self) -> dict:
        return {
            "blacklisted_ips": len(self.blacklisted_ips),
            "blacklisted_domains": len(self.blacklisted_domains),
        }
