"""
HTTPAnalyzer - Phân tích chuyên sâu lưu lượng HTTP

Chức năng:
- Trích xuất HTTP request/response đầy đủ
- Phát hiện truyền thông tin nhạy cảm (credentials) dạng rõ
- Ghi nhận User-Agent, URL truy cập
"""

from typing import Any, Dict, List, Optional
from collections import defaultdict

from scapy.all import Raw


class HTTPAnalyzer:
    """Phân tích chuyên sâu lưu lượng HTTP."""

    # Các từ khóa nhạy cảm cần tìm trong payload
    SENSITIVE_KEYWORDS = [
        "password=", "passwd=", "pwd=", "pass=",
        "username=", "user=", "login=", "email=",
        "token=", "api_key=", "apikey=", "secret=",
        "authorization:", "cookie:",
    ]

    HTTP_METHODS = ["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "CONNECT"]

    def __init__(self):
        self.request_history: List[Dict[str, Any]] = []
        self.url_frequency: Dict[str, int] = defaultdict(int)
        self.user_agents: Dict[str, int] = defaultdict(int)

    def analyze(self, packet, src_ip: str = "", dst_ip: str = "") -> Optional[Dict[str, Any]]:
        """
        Phân tích gói tin HTTP.

        Returns:
            dict hoặc None nếu không phải HTTP
        """
        if not packet.haslayer(Raw):
            return None

        try:
            payload = packet[Raw].load.decode("utf-8", errors="replace")
        except Exception:
            return None

        # Kiểm tra xem có phải HTTP không
        is_request = any(payload.startswith(m + " ") for m in self.HTTP_METHODS)
        is_response = payload.startswith("HTTP/")

        if not is_request and not is_response:
            return None

        result = {
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "is_request": is_request,
            "method": None,
            "url": None,
            "http_version": None,
            "status_code": None,
            "status_text": None,
            "headers": {},
            "sensitive_data": [],
            "body_preview": "",
        }

        lines = payload.split("\r\n") if "\r\n" in payload else payload.split("\n")

        if is_request and lines:
            # Parse request line: "GET /path HTTP/1.1"
            parts = lines[0].split(" ", 2)
            if len(parts) >= 2:
                result["method"] = parts[0]
                result["url"] = parts[1]
                if len(parts) >= 3:
                    result["http_version"] = parts[2]

            self.url_frequency[result["url"]] += 1

        elif is_response and lines:
            # Parse status line: "HTTP/1.1 200 OK"
            parts = lines[0].split(" ", 2)
            if len(parts) >= 2:
                result["http_version"] = parts[0]
                result["status_code"] = parts[1]
                if len(parts) >= 3:
                    result["status_text"] = parts[2]

        # Parse headers
        header_end = False
        body_lines = []
        for line in lines[1:]:
            if not line.strip():
                header_end = True
                continue
            if not header_end:
                if ": " in line:
                    key, val = line.split(": ", 1)
                    result["headers"][key.lower()] = val
                    if key.lower() == "user-agent":
                        self.user_agents[val] += 1
            else:
                body_lines.append(line)

        result["body_preview"] = "\n".join(body_lines[:5])

        # Kiểm tra dữ liệu nhạy cảm
        result["sensitive_data"] = self._check_sensitive(payload)

        self.request_history.append(result)
        return result

    def _check_sensitive(self, payload: str) -> List[str]:
        """Tìm kiếm thông tin nhạy cảm trong payload HTTP."""
        found = []
        payload_lower = payload.lower()
        for keyword in self.SENSITIVE_KEYWORDS:
            if keyword.lower() in payload_lower:
                # Trích xuất context xung quanh keyword
                idx = payload_lower.index(keyword.lower())
                start = max(0, idx - 10)
                end = min(len(payload), idx + len(keyword) + 30)
                context = payload[start:end].replace("\n", " ").replace("\r", "")
                found.append(f"CLEARTEXT_CREDENTIAL: ...{context}...")
        return found

    def get_stats(self) -> Dict[str, Any]:
        """Trả về thống kê HTTP."""
        return {
            "total_requests": len(self.request_history),
            "unique_urls": len(self.url_frequency),
            "top_urls": sorted(self.url_frequency.items(), key=lambda x: x[1], reverse=True)[:10],
            "top_user_agents": sorted(self.user_agents.items(), key=lambda x: x[1], reverse=True)[:5],
        }
