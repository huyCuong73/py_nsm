"""
GeoIP - Xác định vị trí địa lý của IP address

Sử dụng GeoLite2 database từ MaxMind.
Cần tải file GeoLite2-Country.mmdb từ https://dev.maxmind.com/geoip/geolite2-free-geolocation-data
"""

from typing import Any, Dict, Optional


class GeoIPLookup:
    """Tra cứu vị trí địa lý của IP address."""

    def __init__(self, database_path: str = "data/GeoLite2-Country.mmdb"):
        self.database_path = database_path
        self.reader = None
        self.enabled = False

        try:
            import geoip2.database
            self.reader = geoip2.database.Reader(database_path)
            self.enabled = True
        except FileNotFoundError:
            print(f"[!] GeoIP database not found: {database_path}")
            print("[!] GeoIP lookup disabled. Download from: https://dev.maxmind.com/geoip/geolite2-free-geolocation-data")
        except ImportError:
            print("[!] geoip2 library not installed. Run: pip install geoip2")
        except Exception as e:
            print(f"[!] GeoIP init error: {e}")

    def lookup(self, ip: str) -> Optional[Dict[str, Any]]:
        """
        Tra cứu thông tin địa lý của IP.

        Returns:
            dict với country, iso_code, hoặc None nếu không tìm thấy
        """
        if not self.enabled or not self.reader:
            return None

        try:
            response = self.reader.country(ip)
            return {
                "ip": ip,
                "country": response.country.name or "Unknown",
                "iso_code": response.country.iso_code or "??",
                "continent": response.continent.name or "Unknown",
            }
        except Exception:
            return None

    def is_suspicious_country(
        self, ip: str, suspicious_codes: list
    ) -> Optional[Dict[str, Any]]:
        """
        Kiểm tra IP có đến từ quốc gia đáng ngờ không.

        Args:
            ip: Địa chỉ IP
            suspicious_codes: Danh sách mã quốc gia ISO (vd: ["CN", "RU", "KP"])

        Returns:
            dict nếu IP thuộc quốc gia đáng ngờ, None nếu không
        """
        if not suspicious_codes:
            return None

        result = self.lookup(ip)
        if result and result.get("iso_code", "").upper() in [
            c.upper() for c in suspicious_codes
        ]:
            return result
        return None

    def close(self):
        """Đóng database reader."""
        if self.reader:
            self.reader.close()
