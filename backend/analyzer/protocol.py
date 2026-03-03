"""
ProtocolAnalyzer - Phân tích header gói tin ở các tầng giao thức

Hỗ trợ phân tích:
- Tầng 2 (Data Link): Ethernet - MAC nguồn/đích
- Tầng 3 (Network): IP - địa chỉ nguồn/đích, TTL, Protocol
- Tầng 4 (Transport): TCP/UDP - port nguồn/đích, TCP flags
- Tầng 7 (Application): DNS, HTTP cơ bản
"""

from typing import Any, Dict, Optional
from scapy.all import (
    Ether, IP, IPv6, TCP, UDP, ICMP,
    DNS, DNSQR, DNSRR,
    ARP, Raw,
)

from utils.helpers import (
    get_protocol_name,
    get_tcp_flags,
    safe_decode_payload,
    is_private_ip,
    timestamp_now,
)


class ProtocolAnalyzer:
    """Phân tích gói tin và trích xuất thông tin từ các tầng giao thức."""

    @staticmethod
    def analyze(packet) -> Dict[str, Any]:
        """
        Phân tích toàn diện một gói tin.

        Args:
            packet: Gói tin Scapy

        Returns:
            dict: Thông tin gói tin đã phân tích
        """
        result = {
            "timestamp": timestamp_now(),
            "length": len(packet),
            "layers": [],
            # Layer 2
            "src_mac": None,
            "dst_mac": None,
            # Layer 3
            "src_ip": None,
            "dst_ip": None,
            "ttl": None,
            "protocol": None,
            "protocol_name": None,
            # Layer 4
            "src_port": None,
            "dst_port": None,
            "tcp_flags": None,
            "tcp_flags_str": None,
            # Layer 7
            "app_protocol": None,
            "app_data": {},
            # Payload
            "payload": b"",
            "payload_text": "",
            # Metadata
            "direction": None,  # inbound / outbound / internal / external
            "summary": "",
        }

        # === LAYER 2: Ethernet ===
        if packet.haslayer(Ether):
            result["layers"].append("Ethernet")
            result["src_mac"] = packet[Ether].src
            result["dst_mac"] = packet[Ether].dst

        # === LAYER 2: ARP ===
        if packet.haslayer(ARP):
            result["layers"].append("ARP")
            arp = packet[ARP]
            result["app_protocol"] = "ARP"
            result["app_data"] = {
                "op": "request" if arp.op == 1 else "reply",
                "src_mac": arp.hwsrc,
                "src_ip": arp.psrc,
                "dst_mac": arp.hwdst,
                "dst_ip": arp.pdst,
            }
            result["src_ip"] = arp.psrc
            result["dst_ip"] = arp.pdst
            result["summary"] = (
                f"ARP {'Request' if arp.op == 1 else 'Reply'}: "
                f"{arp.psrc} ({arp.hwsrc}) -> {arp.pdst} ({arp.hwdst})"
            )
            return result

        # === LAYER 3: IPv4 ===
        if packet.haslayer(IP):
            result["layers"].append("IP")
            ip = packet[IP]
            result["src_ip"] = ip.src
            result["dst_ip"] = ip.dst
            result["ttl"] = ip.ttl
            result["protocol"] = ip.proto
            result["protocol_name"] = get_protocol_name(ip.proto)

        # === LAYER 3: IPv6 ===
        elif packet.haslayer(IPv6):
            result["layers"].append("IPv6")
            ipv6 = packet[IPv6]
            result["src_ip"] = ipv6.src
            result["dst_ip"] = ipv6.dst
            result["ttl"] = ipv6.hlim
            result["protocol_name"] = "IPv6"

        # === LAYER 4: TCP ===
        if packet.haslayer(TCP):
            result["layers"].append("TCP")
            tcp = packet[TCP]
            result["src_port"] = tcp.sport
            result["dst_port"] = tcp.dport
            result["tcp_flags"] = tcp.flags
            result["tcp_flags_str"] = get_tcp_flags(int(tcp.flags))

        # === LAYER 4: UDP ===
        elif packet.haslayer(UDP):
            result["layers"].append("UDP")
            udp = packet[UDP]
            result["src_port"] = udp.sport
            result["dst_port"] = udp.dport

        # === LAYER 4: ICMP ===
        elif packet.haslayer(ICMP):
            result["layers"].append("ICMP")
            icmp = packet[ICMP]
            result["app_protocol"] = "ICMP"
            icmp_types = {0: "Echo Reply", 3: "Dest Unreachable", 8: "Echo Request", 11: "Time Exceeded"}
            result["app_data"] = {
                "type": icmp.type,
                "code": icmp.code,
                "type_name": icmp_types.get(icmp.type, f"Type {icmp.type}"),
            }

        # === LAYER 7: DNS ===
        if packet.haslayer(DNS):
            result["layers"].append("DNS")
            result["app_protocol"] = "DNS"
            dns = packet[DNS]
            dns_data = {"queries": [], "answers": []}

            if dns.haslayer(DNSQR):
                qname = dns[DNSQR].qname.decode("utf-8", errors="replace").rstrip(".")
                dns_data["queries"].append(qname)

            if dns.haslayer(DNSRR):
                for i in range(dns.ancount):
                    try:
                        rr = dns.an[i]
                        dns_data["answers"].append({
                            "name": rr.rrname.decode("utf-8", errors="replace").rstrip("."),
                            "rdata": str(rr.rdata),
                            "type": rr.type,
                        })
                    except Exception:
                        pass

            result["app_data"] = dns_data

        # === PAYLOAD ===
        if packet.haslayer(Raw):
            result["payload"] = bytes(packet[Raw].load)
            result["payload_text"] = safe_decode_payload(result["payload"])

            # Phát hiện HTTP
            payload_str = result["payload_text"]
            if any(payload_str.startswith(m) for m in ["GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH "]):
                result["app_protocol"] = "HTTP"
                result["layers"].append("HTTP")
                lines = payload_str.split("\r\n") if "\r\n" in payload_str else payload_str.split("\n")
                if lines:
                    result["app_data"]["request_line"] = lines[0]
                    headers = {}
                    for line in lines[1:]:
                        if ": " in line:
                            key, val = line.split(": ", 1)
                            headers[key.lower()] = val
                    result["app_data"]["headers"] = headers

            elif payload_str.startswith("HTTP/"):
                result["app_protocol"] = "HTTP"
                result["layers"].append("HTTP")
                lines = payload_str.split("\r\n") if "\r\n" in payload_str else payload_str.split("\n")
                if lines:
                    result["app_data"]["status_line"] = lines[0]

        # === DIRECTION ===
        if result["src_ip"] and result["dst_ip"]:
            src_private = is_private_ip(result["src_ip"])
            dst_private = is_private_ip(result["dst_ip"])
            if src_private and dst_private:
                result["direction"] = "internal"
            elif src_private and not dst_private:
                result["direction"] = "outbound"
            elif not src_private and dst_private:
                result["direction"] = "inbound"
            else:
                result["direction"] = "external"

        # === SUMMARY ===
        result["summary"] = ProtocolAnalyzer._build_summary(result)
        return result

    @staticmethod
    def _build_summary(info: Dict[str, Any]) -> str:
        """Tạo chuỗi tóm tắt ngắn gọn cho gói tin."""
        parts = []

        src = info.get("src_ip", "?")
        dst = info.get("dst_ip", "?")

        if info.get("src_port"):
            src += f":{info['src_port']}"
        if info.get("dst_port"):
            dst += f":{info['dst_port']}"

        proto = info.get("app_protocol") or info.get("protocol_name") or "Unknown"
        parts.append(f"{proto} {src} → {dst}")

        # Thêm thông tin chi tiết
        if info.get("tcp_flags_str"):
            parts.append(f"[{info['tcp_flags_str']}]")

        if info.get("app_protocol") == "DNS" and info["app_data"].get("queries"):
            parts.append(f"Query: {info['app_data']['queries'][0]}")

        if info.get("app_protocol") == "HTTP":
            if info["app_data"].get("request_line"):
                parts.append(info["app_data"]["request_line"])
            elif info["app_data"].get("status_line"):
                parts.append(info["app_data"]["status_line"])

        if info.get("app_protocol") == "ICMP":
            parts.append(info["app_data"].get("type_name", ""))

        return " | ".join(parts)
