"""
PacketCapture - Engine bắt gói tin (live sniffing + đọc file pcap)

Sử dụng Scapy làm backend, hỗ trợ:
- Bắt gói tin trực tiếp trên bất kỳ interface nào
- Đọc file .pcap offline
- Lọc BPF ở tầng kernel
- Xuất file .pcap
- Kiến trúc callback-based (đẩy gói tin qua Queue cho analyzer)
"""

import os
import time
import signal
import threading
from queue import Queue
from typing import Callable, Optional, List
from datetime import datetime

from scapy.all import sniff, wrpcap, rdpcap, conf, get_if_list
from scapy.sessions import TCPSession

from utils.helpers import timestamp_now


class PacketCapture:
    """
    Engine bắt gói tin chính.

    Hỗ trợ 2 chế độ:
    1. Live capture: Bắt trực tiếp trên interface mạng
    2. Offline: Đọc và phân tích file .pcap có sẵn
    """

    def __init__(
        self,
        interface: Optional[str] = None,
        bpf_filter: str = "",
        promisc: bool = True,
        snap_length: int = 65535,
        packet_queue: Optional[Queue] = None,
    ):
        self.interface = interface or conf.iface
        self.bpf_filter = bpf_filter
        self.promisc = promisc
        self.snap_length = snap_length
        self.packet_queue = packet_queue or Queue()

        # State
        self._running = False
        self._sniffer_thread: Optional[threading.Thread] = None
        self._captured_packets: List = []
        self._packet_count = 0
        self._start_time: Optional[float] = None

        # Callbacks
        self._callbacks: List[Callable] = []

    def register_callback(self, callback: Callable) -> None:
        """Đăng ký callback function, sẽ được gọi cho mỗi gói tin bắt được."""
        self._callbacks.append(callback)

    def _process_packet(self, packet) -> None:
        """Xử lý từng gói tin: đẩy vào queue và gọi callbacks."""
        self._packet_count += 1

        # Đẩy vào queue để các analyzer/detector xử lý
        if self.packet_queue:
            self.packet_queue.put(packet)

        # Gọi tất cả callbacks đã đăng ký
        for callback in self._callbacks:
            try:
                callback(packet)
            except Exception as e:
                print(f"[!] Callback error: {e}")

    def start_live_capture(self, count: int = 0, timeout: int = 0) -> None:
        """
        Bắt đầu bắt gói tin trực tiếp.

        Args:
            count: Số gói tin tối đa (0 = không giới hạn)
            timeout: Thời gian tối đa (giây, 0 = không giới hạn)
        """
        self._running = True
        self._start_time = time.time()

        print(f"[*] Starting capture on interface: {self.interface}")
        if self.bpf_filter:
            print(f"[*] BPF filter: {self.bpf_filter}")
        print(f"[*] Promiscuous mode: {'ON' if self.promisc else 'OFF'}")
        print(f"[*] Press Ctrl+C to stop.\n")

        try:
            sniff(
                iface=self.interface,
                filter=self.bpf_filter,
                prn=self._process_packet,
                store=False,  # QUAN TRỌNG: không lưu vào RAM
                count=count if count > 0 else 0,
                timeout=timeout if timeout > 0 else None,
                promisc=self.promisc,
                session=TCPSession,
                stop_filter=lambda _: not self._running,
            )
        except PermissionError:
            print("[!] ERROR: Cần quyền Administrator/Root để bắt gói tin!")
            print("[!] Hãy chạy lại với quyền admin.")
        except Exception as e:
            print(f"[!] Capture error: {e}")
        finally:
            self._running = False

    def start_live_capture_async(self, count: int = 0, timeout: int = 0) -> None:
        """Bắt gói tin trong thread riêng (non-blocking)."""
        self._sniffer_thread = threading.Thread(
            target=self.start_live_capture,
            args=(count, timeout),
            daemon=True,
        )
        self._sniffer_thread.start()

    def stop(self) -> dict:
        """
        Dừng bắt gói tin và trả về thống kê phiên.

        Returns:
            dict: Thống kê phiên gồm số gói, thời gian, tốc độ
        """
        self._running = False
        if self._sniffer_thread and self._sniffer_thread.is_alive():
            self._sniffer_thread.join(timeout=3)

        elapsed = time.time() - self._start_time if self._start_time else 0
        stats = {
            "total_packets": self._packet_count,
            "duration_seconds": round(elapsed, 2),
            "packets_per_second": round(self._packet_count / elapsed, 2) if elapsed > 0 else 0,
            "interface": self.interface,
            "bpf_filter": self.bpf_filter or "none",
        }
        return stats

    def read_pcap(self, filepath: str) -> None:
        """
        Đọc file .pcap và xử lý từng gói tin.

        Args:
            filepath: Đường dẫn tới file .pcap
        """
        if not os.path.exists(filepath):
            print(f"[!] File not found: {filepath}")
            return

        print(f"[*] Reading pcap file: {filepath}")
        self._start_time = time.time()

        try:
            packets = rdpcap(filepath)
            print(f"[*] Loaded {len(packets)} packets from file.\n")

            for packet in packets:
                self._process_packet(packet)

        except Exception as e:
            print(f"[!] Error reading pcap: {e}")

    def save_pcap(self, packets: list, filepath: Optional[str] = None) -> str:
        """
        Lưu danh sách gói tin ra file .pcap.

        Args:
            packets: Danh sách gói tin Scapy
            filepath: Đường dẫn file (tự động tạo nếu không chỉ định)

        Returns:
            str: Đường dẫn file đã lưu
        """
        if not filepath:
            os.makedirs("captures", exist_ok=True)
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filepath = f"captures/capture_{timestamp}.pcap"

        wrpcap(filepath, packets)
        print(f"[+] Saved {len(packets)} packets to {filepath}")
        return filepath

    @staticmethod
    def list_interfaces() -> List[str]:
        """Liệt kê tất cả interface mạng khả dụng."""
        interfaces = get_if_list()
        return interfaces

    @property
    def is_running(self) -> bool:
        return self._running

    @property
    def packet_count(self) -> int:
        return self._packet_count
