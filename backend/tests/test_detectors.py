"""
Unit Tests cho Detector modules.

Chạy: pytest tests/ -v
"""

import time
from unittest.mock import MagicMock

from scapy.all import Ether, IP, TCP, UDP, ARP

from detector.port_scan import PortScanDetector
from detector.syn_flood import SynFloodDetector
from detector.arp_spoof import ArpSpoofDetector
from detector.rules_engine import RulesEngine
from analyzer.protocol import ProtocolAnalyzer


class TestPortScanDetector:
    """Tests cho PortScanDetector."""

    def test_no_alert_below_threshold(self):
        """Không alert khi số port dưới ngưỡng."""
        detector = PortScanDetector(max_ports_per_minute=10, window_seconds=60)

        for port in range(5):
            pkt = Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(dport=port, flags="S")
            info = ProtocolAnalyzer.analyze(pkt)
            alert = detector.analyze(pkt, info)

        assert alert is None

    def test_alert_on_port_scan(self):
        """Alert khi quét nhiều port."""
        detector = PortScanDetector(max_ports_per_minute=5, window_seconds=60)

        alert = None
        for port in range(10):
            pkt = Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(dport=port, flags="S")
            info = ProtocolAnalyzer.analyze(pkt)
            result = detector.analyze(pkt, info)
            if result:
                alert = result

        assert alert is not None
        assert "Port Scan" in alert.message

    def test_ignore_non_syn(self):
        """Bỏ qua gói không phải SYN."""
        detector = PortScanDetector(max_ports_per_minute=5, window_seconds=60)

        for port in range(20):
            pkt = Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(dport=port, flags="A")
            info = ProtocolAnalyzer.analyze(pkt)
            alert = detector.analyze(pkt, info)

        assert alert is None


class TestSynFloodDetector:
    """Tests cho SynFloodDetector."""

    def test_no_alert_normal_traffic(self):
        """Không alert với traffic bình thường."""
        detector = SynFloodDetector(max_syn_per_second=10, window_seconds=5)

        for i in range(3):
            pkt = Ether() / IP(src=f"10.0.0.{i}", dst="10.0.0.100") / TCP(flags="S")
            info = ProtocolAnalyzer.analyze(pkt)
            alert = detector.analyze(pkt, info)

        assert alert is None

    def test_alert_on_syn_flood(self):
        """Alert khi có SYN flood."""
        detector = SynFloodDetector(max_syn_per_second=5, window_seconds=10)

        alert = None
        for i in range(100):
            pkt = Ether() / IP(src=f"10.0.{i // 256}.{i % 256}", dst="10.0.0.100") / TCP(flags="S")
            info = ProtocolAnalyzer.analyze(pkt)
            result = detector.analyze(pkt, info)
            if result:
                alert = result

        assert alert is not None
        assert "SYN Flood" in alert.message


class TestArpSpoofDetector:
    """Tests cho ArpSpoofDetector."""

    def test_no_alert_consistent_arp(self):
        """Không alert khi ARP table nhất quán."""
        detector = ArpSpoofDetector()

        for _ in range(5):
            pkt = Ether() / ARP(op=2, psrc="10.0.0.1", hwsrc="aa:bb:cc:dd:ee:ff")
            info = {"src_ip": "10.0.0.1"}
            alert = detector.analyze(pkt, info)

        assert alert is None

    def test_alert_on_mac_change(self):
        """Alert khi MAC thay đổi cho cùng IP."""
        detector = ArpSpoofDetector()

        # Gửi ARP reply với MAC gốc
        pkt1 = Ether() / ARP(op=2, psrc="10.0.0.1", hwsrc="aa:bb:cc:dd:ee:ff")
        detector.analyze(pkt1, {"src_ip": "10.0.0.1"})

        # Gửi ARP reply với MAC khác cho cùng IP
        pkt2 = Ether() / ARP(op=2, psrc="10.0.0.1", hwsrc="11:22:33:44:55:66")
        alert = detector.analyze(pkt2, {"src_ip": "10.0.0.1"})

        assert alert is not None
        assert "ARP Spoofing" in alert.message


class TestRulesEngine:
    """Tests cho RulesEngine."""

    def test_rule_match_port(self):
        """Rule match theo port đích."""
        rules = [{
            "name": "SSH Alert",
            "enabled": True,
            "severity": "high",
            "protocol": "tcp",
            "src_ip": "any",
            "dst_ip": "any",
            "src_port": 0,
            "dst_port": 22,
            "threshold": 1,
            "window": 0,
            "payload_contains": [],
            "description": "SSH connection detected",
        }]

        engine = RulesEngine(rules)
        pkt = Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(dport=22)
        info = ProtocolAnalyzer.analyze(pkt)
        alert = engine.analyze(pkt, info)

        assert alert is not None
        assert "SSH Alert" in alert.message

    def test_rule_no_match(self):
        """Rule không match khi port khác."""
        rules = [{
            "name": "SSH Alert",
            "enabled": True,
            "severity": "high",
            "protocol": "tcp",
            "src_ip": "any",
            "dst_ip": "any",
            "src_port": 0,
            "dst_port": 22,
            "threshold": 1,
            "window": 0,
            "payload_contains": [],
            "description": "SSH connection detected",
        }]

        engine = RulesEngine(rules)
        pkt = Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(dport=80)
        info = ProtocolAnalyzer.analyze(pkt)
        alert = engine.analyze(pkt, info)

        assert alert is None


class TestProtocolAnalyzer:
    """Tests cho ProtocolAnalyzer."""

    def test_analyze_tcp_packet(self):
        """Phân tích gói TCP cơ bản."""
        pkt = Ether() / IP(src="192.168.1.1", dst="10.0.0.1") / TCP(sport=12345, dport=80, flags="S")
        info = ProtocolAnalyzer.analyze(pkt)

        assert info["src_ip"] == "192.168.1.1"
        assert info["dst_ip"] == "10.0.0.1"
        assert info["src_port"] == 12345
        assert info["dst_port"] == 80
        assert "SYN" in info["tcp_flags_str"]

    def test_analyze_udp_packet(self):
        """Phân tích gói UDP."""
        pkt = Ether() / IP(src="192.168.1.1", dst="8.8.8.8") / UDP(sport=5000, dport=53)
        info = ProtocolAnalyzer.analyze(pkt)

        assert info["src_ip"] == "192.168.1.1"
        assert info["dst_ip"] == "8.8.8.8"
        assert info["dst_port"] == 53

    def test_direction_detection(self):
        """Phát hiện hướng traffic."""
        # Internal
        pkt = Ether() / IP(src="192.168.1.1", dst="10.0.0.1") / TCP()
        info = ProtocolAnalyzer.analyze(pkt)
        assert info["direction"] == "internal"

        # Outbound
        pkt = Ether() / IP(src="192.168.1.1", dst="8.8.8.8") / TCP()
        info = ProtocolAnalyzer.analyze(pkt)
        assert info["direction"] == "outbound"
