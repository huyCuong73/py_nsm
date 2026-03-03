"""
WebSocket Manager - Quản lý kết nối WebSocket và broadcast dữ liệu realtime

Broadcast:
- Gói tin mới bắt được
- Cảnh báo bảo mật
- Cập nhật thống kê
"""

import asyncio
import json
import time
from typing import Any, Dict, List, Set

from fastapi import WebSocket, WebSocketDisconnect


class ConnectionManager:
    """Quản lý tất cả kết nối WebSocket từ frontend."""

    def __init__(self):
        self.active_connections: List[WebSocket] = []
        self._packet_buffer: List[Dict] = []
        self._alert_buffer: List[Dict] = []
        self._buffer_size = 500  # Giữ tối đa 500 items

    async def connect(self, websocket: WebSocket):
        """Chấp nhận kết nối WebSocket mới."""
        await websocket.accept()
        self.active_connections.append(websocket)

    def disconnect(self, websocket: WebSocket):
        """Xóa kết nối đã đóng."""
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)

    async def broadcast(self, message: Dict[str, Any]):
        """Broadcast message đến tất cả client."""
        if not self.active_connections:
            return

        data = json.dumps(message, default=str)
        disconnected = []

        for connection in self.active_connections:
            try:
                await connection.send_text(data)
            except Exception:
                disconnected.append(connection)

        # Dọn dẹp kết nối đã chết
        for conn in disconnected:
            self.disconnect(conn)

    async def broadcast_packet(self, packet_info: Dict[str, Any]):
        """Broadcast thông tin gói tin mới."""
        # Lọc bớt dữ liệu nặng trước khi gửi
        slim_info = {
            "type": "packet",
            "timestamp": packet_info.get("timestamp", ""),
            "src_ip": packet_info.get("src_ip", ""),
            "dst_ip": packet_info.get("dst_ip", ""),
            "src_port": packet_info.get("src_port"),
            "dst_port": packet_info.get("dst_port"),
            "protocol": packet_info.get("app_protocol") or packet_info.get("protocol_name", ""),
            "length": packet_info.get("length", 0),
            "direction": packet_info.get("direction", ""),
            "tcp_flags": packet_info.get("tcp_flags_str", ""),
            "summary": packet_info.get("summary", ""),
            "layers": packet_info.get("layers", []),
        }

        # Buffer cho history
        self._packet_buffer.append(slim_info)
        if len(self._packet_buffer) > self._buffer_size:
            self._packet_buffer = self._packet_buffer[-self._buffer_size:]

        await self.broadcast(slim_info)

    async def broadcast_alert(self, alert_dict: Dict[str, Any]):
        """Broadcast cảnh báo bảo mật."""
        message = {
            "type": "alert",
            **alert_dict,
        }

        self._alert_buffer.append(message)
        if len(self._alert_buffer) > self._buffer_size:
            self._alert_buffer = self._alert_buffer[-self._buffer_size:]

        await self.broadcast(message)

    async def broadcast_stats(self, stats: Dict[str, Any]):
        """Broadcast cập nhật thống kê."""
        await self.broadcast({
            "type": "stats",
            **stats,
        })

    def get_packet_history(self) -> List[Dict]:
        """Trả về buffer gói tin (cho client mới kết nối)."""
        return self._packet_buffer

    def get_alert_history(self) -> List[Dict]:
        """Trả về buffer cảnh báo."""
        return self._alert_buffer

    @property
    def client_count(self) -> int:
        return len(self.active_connections)


# Singleton instance
ws_manager = ConnectionManager()
