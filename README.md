# 🛡️ Py_nsm - Network Security Monitor

Công cụ phân tích gói tin và giám sát an toàn mạng được xây dựng bằng Python.

## ✨ Tính năng

### Core
- 🔍 **Bắt gói tin trực tiếp** (Live Sniffing) trên bất kỳ interface nào
- 📂 **Đọc file .pcap** offline để phân tích
- 🔧 **Lọc BPF** (Berkeley Packet Filter) ở tầng kernel
- 💾 **Xuất file .pcap** tương thích với Wireshark/tcpdump

### Phân tích giao thức
- 📡 **Ethernet** - MAC nguồn/đích
- 🌐 **IPv4/IPv6** - IP nguồn/đích, TTL, Protocol
- 🔌 **TCP/UDP** - Port nguồn/đích, TCP flags
- 📧 **DNS** - Trích xuất truy vấn, phát hiện DNS tunneling
- 🌍 **HTTP** - Request/Response parsing, phát hiện credentials
- 📢 **ARP** - Theo dõi ARP table
- 🏓 **ICMP** - Echo request/reply

### Phát hiện mối đe dọa (IDS)
- 🔴 **Port Scan Detection** - Phát hiện quét cổng (nmap-style)
- 🔴 **SYN Flood Detection** - Phát hiện tấn công DoS/DDoS
- 🔴 **ARP Spoofing Detection** - Phát hiện tấn công MITM
- 🔴 **DNS Anomaly Detection** - Phát hiện DNS tunneling, DGA
- 🔴 **Cleartext Credential Detection** - Phát hiện mật khẩu truyền dạng rõ
- 🔴 **Rule-based Engine** - Hệ thống luật tùy chỉnh (Snort-lite)

### Threat Intelligence
- 📋 **IP/Domain Blacklist** - Tra cứu danh sách đen
- 🗺️ **GeoIP Lookup** - Xác định vị trí địa lý của IP

### Reporting
- 📊 **Thống kê lưu lượng** - Protocol, IP, Port, Direction
- 📝 **Log file** - Ghi cảnh báo ra file
- 📱 **Telegram Alert** - Cảnh báo realtime qua Telegram Bot
- 🖥️ **Rich CLI** - Hiển thị màu sắc trên console

## 🚀 Cài đặt

### Yêu cầu
- Python 3.8+
- Quyền Administrator/Root (để bắt gói tin)
- Npcap (Windows) hoặc libpcap (Linux)

### Cài đặt dependencies

```bash
pip install -r requirements.txt
```

### Cài đặt Npcap (Windows)
Tải và cài đặt từ: https://npcap.com/#download
> ⚠️ Chọn "Install in WinPcap API-compatible mode" khi cài đặt.

## 📖 Sử dụng

### Bắt gói tin trực tiếp
```bash
# Bắt trên interface mặc định
python main.py

# Chỉ định interface
python main.py -i "Ethernet"

# Lọc BPF
python main.py -f "tcp port 80"

# Giới hạn số gói tin
python main.py -c 1000

# Giới hạn thời gian (giây)
python main.py -t 60
```

### Phân tích file .pcap
```bash
python main.py -r captures/sample.pcap
```

### Xuất file .pcap
```bash
python main.py -o captures/output.pcap
```

### Liệt kê interfaces
```bash
python main.py --list-interfaces
```

### Chỉ hiển thị thống kê
```bash
python main.py --stats-only
```

## 🏗️ Cấu trúc dự án

```
Py_nsm/
├── main.py              # Entry point (CLI)
├── config.yaml          # Cấu hình chung
├── rules.yaml           # Luật phát hiện (IDS rules)
├── requirements.txt     # Dependencies
│
├── sniffer/             # Module bắt gói tin
│   └── capture.py       # PacketCapture engine
│
├── analyzer/            # Module phân tích giao thức
│   ├── protocol.py      # Multi-layer protocol analyzer
│   ├── dns.py           # DNS deep analysis
│   └── http.py          # HTTP analysis & credential detection
│
├── detector/            # Module phát hiện mối đe dọa
│   ├── base.py          # BaseDetector, Alert, Severity
│   ├── port_scan.py     # Port scan detection
│   ├── syn_flood.py     # SYN flood detection
│   ├── arp_spoof.py     # ARP spoofing detection
│   └── rules_engine.py  # YAML rule-based engine
│
├── intelligence/        # Module tra cứu mối đe dọa
│   ├── blacklist.py     # IP/Domain blacklist
│   └── geoip.py         # GeoIP location lookup
│
├── reporter/            # Module báo cáo & cảnh báo
│   ├── logger.py        # Alert logging (file + console)
│   ├── stats.py         # Traffic statistics
│   └── alert.py         # Multi-channel alerts (Telegram)
│
├── utils/               # Tiện ích dùng chung
│   ├── config_loader.py # YAML config loader (singleton)
│   └── helpers.py       # Helper functions
│
├── data/                # Dữ liệu tham chiếu
│   ├── blacklist_ips.txt
│   └── blacklist_domains.txt
│
└── tests/               # Unit tests
    └── test_detectors.py
```

## ⚙️ Cấu hình

### config.yaml
Chỉnh sửa file `config.yaml` để tùy chỉnh:
- Interface mạng
- BPF filter mặc định
- Ngưỡng phát hiện (thresholds)
- Telegram bot credentials
- GeoIP database path

### rules.yaml
Thêm/sửa các rules phát hiện trong `rules.yaml`. Mỗi rule hỗ trợ:
- Lọc theo protocol, IP, port
- Tìm kiếm từ khóa trong payload
- Threshold + time window

## 🧪 Chạy tests

```bash
pytest tests/ -v
```

## 📄 License

MIT License
