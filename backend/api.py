"""
API - FastAPI REST endpoints cho frontend

Cung cấp:
- GET /api/stats — Thống kê lưu lượng
- GET /api/alerts — Danh sách cảnh báo
- GET /api/rules — Danh sách rules hiện tại
- GET /api/interfaces — Liệt kê network interfaces
- GET /api/config — Cấu hình hiện tại
- POST /api/capture/start — Bắt đầu bắt gói tin
- POST /api/capture/stop — Dừng bắt gói tin
- GET /api/capture/status — Trạng thái capture
- WS /ws/packets — WebSocket realtime packets + alerts
"""

import asyncio
import os
import threading
import time
from queue import Queue, Empty
from typing import Any, Dict, Optional

from fastapi import APIRouter, WebSocket, WebSocketDisconnect
from fastapi.responses import JSONResponse

from websocket_manager import ws_manager
from utils.config_loader import ConfigLoader
from sniffer.capture import PacketCapture
from analyzer.protocol import ProtocolAnalyzer
from analyzer.dns import DNSAnalyzer
from analyzer.http import HTTPAnalyzer
from detector.port_scan import PortScanDetector
from detector.syn_flood import SynFloodDetector
from detector.arp_spoof import ArpSpoofDetector
from detector.rules_engine import RulesEngine
from detector.base import Alert, Severity
from intelligence.blacklist import BlacklistChecker
from reporter.stats import TrafficStats


router = APIRouter()


class CaptureEngine:
    """Quản lý capture session (chạy trong thread riêng)."""

    def __init__(self):
        self.capture: Optional[PacketCapture] = None
        self.protocol_analyzer = ProtocolAnalyzer()
        self.dns_analyzer: Optional[DNSAnalyzer] = None
        self.http_analyzer: Optional[HTTPAnalyzer] = None
        self.detectors = []
        self.blacklist: Optional[BlacklistChecker] = None
        self.stats = TrafficStats()
        self.alert_logger_list = []  # In-memory alert list
        self._running = False
        self._loop: Optional[asyncio.AbstractEventLoop] = None

    def initialize(self, config: ConfigLoader):
        """Khởi tạo tất cả components từ config."""
        self.dns_analyzer = DNSAnalyzer(
            max_subdomain_length=config.get("thresholds.dns_anomaly.max_subdomain_length", 50),
            max_queries_per_minute=config.get("thresholds.dns_anomaly.max_queries_per_minute", 100),
        )
        self.http_analyzer = HTTPAnalyzer()

        self.detectors = [
            PortScanDetector(
                max_ports_per_minute=config.get("thresholds.port_scan.max_ports_per_minute", 20),
                window_seconds=config.get("thresholds.port_scan.window_seconds", 60),
            ),
            SynFloodDetector(
                max_syn_per_second=config.get("thresholds.syn_flood.max_syn_per_second", 100),
                window_seconds=config.get("thresholds.syn_flood.window_seconds", 10),
            ),
            ArpSpoofDetector(),
        ]

        # Rules Engine
        rules = config.load_rules()
        if rules:
            self.detectors.append(RulesEngine(rules))

        # Blacklist
        self.blacklist = BlacklistChecker(
            ip_file=config.get("intelligence.blacklist.ip_file", "data/blacklist_ips.txt"),
            domain_file=config.get("intelligence.blacklist.domain_file", "data/blacklist_domains.txt"),
        )

    def start(self, interface: str = "", bpf_filter: str = "", count: int = 0, timeout: int = 0):
        """Bắt đầu capture trong thread riêng."""
        if self._running:
            return False

        self.stats = TrafficStats()
        self.alert_logger_list = []

        self.capture = PacketCapture(
            interface=interface or None,
            bpf_filter=bpf_filter,
            promisc=True,
        )

        self.capture.register_callback(self._process_packet)
        self._running = True

        thread = threading.Thread(
            target=self.capture.start_live_capture,
            args=(count, timeout),
            daemon=True,
        )
        thread.start()
        return True

    def stop(self):
        """Dừng capture."""
        if self.capture and self._running:
            stats = self.capture.stop()
            self._running = False
            return stats
        return {}

    def _process_packet(self, packet):
        """Callback xử lý gói tin — chạy trong sniffer thread."""
        packet_info = self.protocol_analyzer.analyze(packet)
        self.stats.update(packet_info)

        src_ip = packet_info.get("src_ip", "")
        dst_ip = packet_info.get("dst_ip", "")

        # DNS analysis
        if self.dns_analyzer:
            dns_result = self.dns_analyzer.analyze(packet, src_ip)
            if dns_result and dns_result.get("anomalies"):
                for anomaly in dns_result["anomalies"]:
                    alert = Alert("DNS Analyzer", Severity.MEDIUM, anomaly, src_ip, dst_ip)
                    self._handle_alert(alert)

        # HTTP analysis
        if self.http_analyzer:
            http_result = self.http_analyzer.analyze(packet, src_ip, dst_ip)
            if http_result and http_result.get("sensitive_data"):
                for sensitive in http_result["sensitive_data"]:
                    alert = Alert("HTTP Analyzer", Severity.HIGH, sensitive, src_ip, dst_ip)
                    self._handle_alert(alert)

        # Detectors
        for detector in self.detectors:
            alert = detector.analyze(packet, packet_info)
            if alert:
                self._handle_alert(alert)

        # Blacklist
        if self.blacklist and src_ip and self.blacklist.is_ip_blacklisted(src_ip):
            alert = Alert("Blacklist", Severity.CRITICAL,
                         f"Traffic from blacklisted IP: {src_ip}", src_ip, dst_ip)
            self._handle_alert(alert)

        # Broadcast packet qua WebSocket (Schedule vào event loop)
        if self._loop and ws_manager.client_count > 0:
            asyncio.run_coroutine_threadsafe(
                ws_manager.broadcast_packet(packet_info),
                self._loop,
            )

    def _handle_alert(self, alert: Alert):
        """Xử lý alert: lưu + broadcast."""
        self.alert_logger_list.append(alert.to_dict())

        if self._loop and ws_manager.client_count > 0:
            asyncio.run_coroutine_threadsafe(
                ws_manager.broadcast_alert(alert.to_dict()),
                self._loop,
            )

    def set_event_loop(self, loop: asyncio.AbstractEventLoop):
        """Set event loop cho async broadcast."""
        self._loop = loop

    @property
    def is_running(self) -> bool:
        return self._running


# Singleton engine
engine = CaptureEngine()


# ============ REST API Routes ============

@router.get("/api/stats")
async def get_stats():
    """Trả về thống kê lưu lượng hiện tại."""
    return engine.stats.get_summary()


@router.get("/api/alerts")
async def get_alerts():
    """Trả về danh sách cảnh báo."""
    return {"alerts": engine.alert_logger_list[-100:]}  # 100 alerts gần nhất


@router.get("/api/rules")
async def get_rules():
    """Trả về danh sách rules đang active."""
    try:
        config = ConfigLoader()
        rules = config.load_rules()
        return {"rules": rules}
    except Exception:
        return {"rules": []}


@router.get("/api/interfaces")
async def get_interfaces():
    """Liệt kê network interfaces."""
    interfaces = PacketCapture.list_interfaces()
    return {"interfaces": interfaces}


@router.get("/api/capture/status")
async def capture_status():
    """Trạng thái capture hiện tại."""
    return {
        "running": engine.is_running,
        "packet_count": engine.stats.total_packets,
        "alert_count": len(engine.alert_logger_list),
        "client_count": ws_manager.client_count,
    }


@router.post("/api/capture/start")
async def start_capture(
    interface: str = "",
    bpf_filter: str = "",
    count: int = 0,
    timeout: int = 0,
):
    """Bắt đầu capture."""
    if engine.is_running:
        return JSONResponse(
            status_code=400,
            content={"error": "Capture already running"}
        )

    engine.set_event_loop(asyncio.get_event_loop())
    success = engine.start(interface, bpf_filter, count, timeout)

    if success:
        return {"status": "started", "interface": interface or "default"}
    else:
        return JSONResponse(
            status_code=500,
            content={"error": "Failed to start capture"}
        )


@router.post("/api/capture/stop")
async def stop_capture():
    """Dừng capture."""
    if not engine.is_running:
        return JSONResponse(
            status_code=400,
            content={"error": "No capture running"}
        )

    stats = engine.stop()
    return {"status": "stopped", "stats": stats}


# ============ WebSocket Route ============

@router.websocket("/ws/packets")
async def websocket_endpoint(websocket: WebSocket):
    """WebSocket endpoint cho realtime packets + alerts."""
    await ws_manager.connect(websocket)

    # Gửi history cho client mới
    try:
        history = {
            "type": "history",
            "packets": ws_manager.get_packet_history()[-50:],
            "alerts": ws_manager.get_alert_history()[-20:],
        }
        await websocket.send_json(history)
    except Exception:
        pass

    try:
        while True:
            # Nhận message từ client (keep-alive hoặc commands)
            data = await websocket.receive_text()
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)
    except Exception:
        ws_manager.disconnect(websocket)
