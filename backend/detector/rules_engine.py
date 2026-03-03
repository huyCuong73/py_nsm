"""
RulesEngine - Rule-based detection engine (Snort-lite)

Đọc rules từ file rules.yaml và đối chiếu từng gói tin
với danh sách rules. Hỗ trợ lọc theo protocol, port, IP,
payload keywords, và threshold/time-window.
"""

import time
from collections import defaultdict
from typing import Any, Dict, List, Optional

from detector.base import BaseDetector, Alert, Severity


class RulesEngine(BaseDetector):
    """Rule-based detection engine đọc luật từ YAML."""

    def __init__(self, rules: List[Dict[str, Any]]):
        super().__init__()
        self.rules = rules

        # Tracking cho threshold-based rules
        # {rule_name: {src_ip: [timestamps]}}
        self._counters: Dict[str, Dict[str, list]] = defaultdict(lambda: defaultdict(list))
        # Cooldown
        self._alerted: Dict[str, float] = {}

    @property
    def name(self) -> str:
        return "Rules Engine"

    def analyze(self, packet, packet_info: Dict[str, Any]) -> Optional[Alert]:
        """Đối chiếu gói tin với tất cả rules."""
        for rule in self.rules:
            alert = self._check_rule(rule, packet, packet_info)
            if alert:
                return alert
        return None

    def _check_rule(
        self, rule: Dict[str, Any], packet, packet_info: Dict[str, Any]
    ) -> Optional[Alert]:
        """Kiểm tra một gói tin với một rule cụ thể."""
        # 1. Kiểm tra protocol
        rule_proto = rule.get("protocol", "any").lower()
        pkt_proto = (packet_info.get("protocol_name") or "").lower()

        if rule_proto != "any":
            if rule_proto not in pkt_proto.lower():
                return None

        # 2. Kiểm tra IP
        src_ip = packet_info.get("src_ip", "")
        dst_ip = packet_info.get("dst_ip", "")

        rule_src_ip = rule.get("src_ip", "any")
        rule_dst_ip = rule.get("dst_ip", "any")

        if rule_src_ip != "any" and src_ip != rule_src_ip:
            return None
        if rule_dst_ip != "any" and dst_ip != rule_dst_ip:
            return None

        # 3. Kiểm tra port
        src_port = packet_info.get("src_port", 0) or 0
        dst_port = packet_info.get("dst_port", 0) or 0

        rule_src_port = rule.get("src_port", 0)
        rule_dst_port = rule.get("dst_port", 0)

        if rule_src_port and src_port != rule_src_port:
            return None
        if rule_dst_port and dst_port != rule_dst_port:
            return None

        # 4. Kiểm tra payload keywords
        payload_keywords = rule.get("payload_contains", [])
        if payload_keywords:
            payload_text = packet_info.get("payload_text", "").lower()
            if not any(kw.lower() in payload_text for kw in payload_keywords):
                return None

        # 5. Threshold checking (nếu có)
        threshold = rule.get("threshold", 1)
        window = rule.get("window", 0)
        rule_name = rule.get("name", "Unknown Rule")

        if threshold > 1 and window > 0:
            now = time.time()
            key = src_ip or "global"
            self._counters[rule_name][key].append(now)

            # Loại bỏ entries cũ
            self._counters[rule_name][key] = [
                t for t in self._counters[rule_name][key]
                if now - t <= window
            ]

            count = len(self._counters[rule_name][key])
            if count < threshold:
                return None

            # Cooldown - tránh alert liên tục
            alert_key = f"{rule_name}:{key}"
            if alert_key in self._alerted and now - self._alerted[alert_key] < window:
                return None
            self._alerted[alert_key] = now

        # === MATCH! Tạo alert ===
        severity_map = {
            "low": Severity.LOW,
            "medium": Severity.MEDIUM,
            "high": Severity.HIGH,
            "critical": Severity.CRITICAL,
        }
        severity = severity_map.get(
            rule.get("severity", "medium").lower(), Severity.MEDIUM
        )

        return self._create_alert(
            severity=severity,
            message=f"Rule '{rule_name}': {rule.get('description', '')}",
            src_ip=src_ip,
            dst_ip=dst_ip,
            details={
                "rule_name": rule_name,
                "matched_port": dst_port,
                "protocol": rule_proto,
            },
        )

    def reload_rules(self, rules: List[Dict[str, Any]]) -> None:
        """Reload rules (có thể dùng khi hot-reload config)."""
        self.rules = rules
        self._counters.clear()
        self._alerted.clear()
