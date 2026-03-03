"""
Helpers - Các hàm tiện ích dùng chung trong toàn bộ project
"""

import time
from datetime import datetime
from typing import Optional


def format_mac(mac_bytes: bytes) -> str:
    """Chuyển đổi MAC address từ bytes sang dạng đọc được (AA:BB:CC:DD:EE:FF)."""
    if not mac_bytes:
        return "N/A"
    return ":".join(f"{b:02x}" for b in mac_bytes)


def format_bytes(num_bytes: int) -> str:
    """Chuyển đổi số bytes sang dạng đọc được (KB, MB, GB)."""
    if num_bytes < 0:
        return "0 B"
    for unit in ["B", "KB", "MB", "GB", "TB"]:
        if num_bytes < 1024.0:
            return f"{num_bytes:.1f} {unit}"
        num_bytes /= 1024.0
    return f"{num_bytes:.1f} PB"


def timestamp_now() -> str:
    """Trả về timestamp hiện tại dạng ISO format."""
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


def timestamp_from_epoch(epoch: float) -> str:
    """Chuyển đổi epoch time sang dạng đọc được."""
    return datetime.fromtimestamp(epoch).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


def get_protocol_name(protocol_num: int) -> str:
    """Chuyển đổi số protocol (từ IP header) sang tên giao thức."""
    protocols = {
        1: "ICMP",
        2: "IGMP",
        6: "TCP",
        17: "UDP",
        41: "IPv6",
        47: "GRE",
        50: "ESP",
        51: "AH",
        58: "ICMPv6",
        89: "OSPF",
        132: "SCTP",
    }
    return protocols.get(protocol_num, f"Unknown({protocol_num})")


def get_tcp_flags(flag_value: int) -> str:
    """Chuyển đổi TCP flags từ số sang dạng chuỗi (SYN, ACK, FIN...)."""
    flags = []
    flag_map = [
        (0x01, "FIN"),
        (0x02, "SYN"),
        (0x04, "RST"),
        (0x08, "PSH"),
        (0x10, "ACK"),
        (0x20, "URG"),
        (0x40, "ECE"),
        (0x80, "CWR"),
    ]
    for mask, name in flag_map:
        if flag_value & mask:
            flags.append(name)
    return ",".join(flags) if flags else "NONE"


def safe_decode_payload(payload: bytes, max_length: int = 200) -> str:
    """Decode payload an toàn, thay thế byte không in được."""
    if not payload:
        return ""
    try:
        text = payload[:max_length].decode("utf-8", errors="replace")
        # Thay thế ký tự không in được
        return "".join(c if c.isprintable() or c in ("\n", "\r", "\t") else "." for c in text)
    except Exception:
        return payload[:max_length].hex()


def is_private_ip(ip: str) -> bool:
    """Kiểm tra xem IP có phải là địa chỉ private không."""
    parts = ip.split(".")
    if len(parts) != 4:
        return False
    try:
        first, second = int(parts[0]), int(parts[1])
    except ValueError:
        return False

    # 10.0.0.0/8
    if first == 10:
        return True
    # 172.16.0.0/12
    if first == 172 and 16 <= second <= 31:
        return True
    # 192.168.0.0/16
    if first == 192 and second == 168:
        return True
    # 127.0.0.0/8 (loopback)
    if first == 127:
        return True
    return False
