#!/usr/bin/env python3
"""
Py_nsm - Network Security Monitor
Entry point: CLI mode + Web Dashboard mode

Usage:
    python main.py                          # CLI: bắt gói tin trên interface mặc định
    python main.py -i eth0                  # CLI: chỉ định interface
    python main.py -r capture.pcap          # CLI: đọc file pcap
    python main.py -f "tcp port 80"         # CLI: lọc BPF
    python main.py --list-interfaces        # Liệt kê interfaces
    python main.py --web                    # Web Dashboard mode (FastAPI + React)
    python main.py --web --port 8000        # Web Dashboard trên port tùy chỉnh
"""

import sys
import os
import signal
import asyncio
import threading
from queue import Queue

import click
from rich.console import Console
from rich.panel import Panel
from rich.text import Text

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
from reporter.logger import AlertLogger
from reporter.stats import TrafficStats


console = Console()


def print_banner():
    """Hiển thị banner khởi động."""
    banner = Text()
    banner.append("╔══════════════════════════════════════════╗\n", style="bold cyan")
    banner.append("║        ", style="bold cyan")
    banner.append("Py_nsm", style="bold white")
    banner.append(" - Network Security Monitor", style="bold cyan")
    banner.append(" ║\n", style="bold cyan")
    banner.append("║        ", style="bold cyan")
    banner.append("Packet Analyzer & IDS Tool", style="dim")
    banner.append("        ║\n", style="bold cyan")
    banner.append("╚══════════════════════════════════════════╝", style="bold cyan")
    console.print(banner)
    console.print()


def run_web_server(host: str, port: int, config_path: str):
    """Khởi chạy Web Dashboard (FastAPI + WebSocket)."""
    import uvicorn
    from fastapi import FastAPI
    from fastapi.middleware.cors import CORSMiddleware
    from api import router, engine

    app = FastAPI(
        title="Py_nsm - Network Security Monitor",
        description="Real-time network packet analysis and intrusion detection",
        version="1.0.0",
    )

    # CORS middleware (cho phép React dev server kết nối)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # Mount API routes
    app.include_router(router)

    # Khởi tạo capture engine với config
    try:
        config = ConfigLoader(config_path)
        engine.initialize(config)
        console.print("[green]✓ Config loaded[/green]")
        rules = config.load_rules()
        console.print(f"[green]✓ Loaded {len(rules)} detection rules[/green]")
    except Exception as e:
        console.print(f"[yellow]⚠️  Config error: {e}, using defaults[/yellow]")

    console.print(f"\n[bold green]🌐 Web Dashboard starting at http://{host}:{port}[/bold green]")
    console.print(f"[dim]   API docs: http://{host}:{port}/docs[/dim]")
    console.print(f"[dim]   WebSocket: ws://{host}:{port}/ws/packets[/dim]")
    console.print()

    uvicorn.run(app, host=host, port=port, log_level="warning")


def run_cli_mode(
    interface, read_pcap, bpf_filter, count, timeout,
    output, config_path, rules_path, no_alerts, stats_only, verbose,
):
    """Chạy ở chế độ CLI (giống phiên bản ban đầu)."""
    # Load config
    try:
        cfg = ConfigLoader(config_path)
    except FileNotFoundError:
        console.print(f"[yellow]⚠️  Config file '{config_path}' not found, using defaults.[/yellow]")
        cfg = None

    # Sniffer
    iface = interface or (cfg.get("capture.interface") if cfg else "") or ""
    bpf = bpf_filter or (cfg.get("capture.bpf_filter") if cfg else "") or ""

    capture = PacketCapture(
        interface=iface if iface else None,
        bpf_filter=bpf,
        promisc=cfg.get("capture.promisc", True) if cfg else True,
    )

    # Analyzers
    protocol_analyzer = ProtocolAnalyzer()
    dns_analyzer = DNSAnalyzer(
        max_subdomain_length=cfg.get("thresholds.dns_anomaly.max_subdomain_length", 50) if cfg else 50,
        max_queries_per_minute=cfg.get("thresholds.dns_anomaly.max_queries_per_minute", 100) if cfg else 100,
    )
    http_analyzer = HTTPAnalyzer()

    # Detectors
    detectors = []
    if not no_alerts:
        detectors.append(PortScanDetector(
            max_ports_per_minute=cfg.get("thresholds.port_scan.max_ports_per_minute", 20) if cfg else 20,
            window_seconds=cfg.get("thresholds.port_scan.window_seconds", 60) if cfg else 60,
        ))
        detectors.append(SynFloodDetector(
            max_syn_per_second=cfg.get("thresholds.syn_flood.max_syn_per_second", 100) if cfg else 100,
            window_seconds=cfg.get("thresholds.syn_flood.window_seconds", 10) if cfg else 10,
        ))
        detectors.append(ArpSpoofDetector())

        if cfg:
            loaded_rules = cfg.load_rules(rules_path)
            if loaded_rules:
                detectors.append(RulesEngine(loaded_rules))
                console.print(f"[green]✓ Loaded {len(loaded_rules)} detection rules[/green]")

    # Intelligence
    blacklist = BlacklistChecker(
        ip_file=cfg.get("intelligence.blacklist.ip_file", "data/blacklist_ips.txt") if cfg else "data/blacklist_ips.txt",
        domain_file=cfg.get("intelligence.blacklist.domain_file", "data/blacklist_domains.txt") if cfg else "data/blacklist_domains.txt",
    )

    # Reporter
    alert_logger = AlertLogger(
        log_file=cfg.get("alerts.log_file", "logs/alerts.log") if cfg else "logs/alerts.log",
        console_output=True,
    )
    traffic_stats = TrafficStats()

    captured_for_save = [] if output else None

    console.print(f"[green]✓ Initialized {len(detectors)} detectors[/green]")
    console.print()

    def process_packet(packet):
        packet_info = protocol_analyzer.analyze(packet)
        traffic_stats.update(packet_info)

        if not stats_only:
            alert_logger.log_packet(packet_info)

        src_ip = packet_info.get("src_ip", "")
        dst_ip = packet_info.get("dst_ip", "")

        dns_result = dns_analyzer.analyze(packet, src_ip)
        if dns_result and dns_result.get("anomalies"):
            for anomaly in dns_result["anomalies"]:
                alert = Alert("DNS Analyzer", Severity.MEDIUM, anomaly, src_ip, dst_ip)
                alert_logger.log_alert(alert)

        http_result = http_analyzer.analyze(packet, src_ip, dst_ip)
        if http_result and http_result.get("sensitive_data"):
            for sensitive in http_result["sensitive_data"]:
                alert = Alert("HTTP Analyzer", Severity.HIGH, sensitive, src_ip, dst_ip)
                alert_logger.log_alert(alert)

        for detector in detectors:
            alert = detector.analyze(packet, packet_info)
            if alert:
                alert_logger.log_alert(alert)

        if blacklist and src_ip and blacklist.is_ip_blacklisted(src_ip):
            alert = Alert("Blacklist", Severity.CRITICAL,
                         f"Traffic from blacklisted IP: {src_ip}", src_ip, dst_ip)
            alert_logger.log_alert(alert)

        if captured_for_save is not None:
            captured_for_save.append(packet)

    capture.register_callback(process_packet)

    def shutdown(sig=None, frame=None):
        console.print("\n\n[bold yellow]⏹ Stopping capture...[/bold yellow]")
        stats = capture.stop()

        if output and captured_for_save:
            capture.save_pcap(captured_for_save, output)

        console.print(Panel.fit(
            f"[bold]Capture Summary[/bold]\n"
            f"  Duration: {stats.get('duration_seconds', 0)}s\n"
            f"  Packets: {stats.get('total_packets', 0)}\n"
            f"  Speed: {stats.get('packets_per_second', 0)} pkt/s\n"
            f"  Interface: {stats.get('interface', 'N/A')}\n"
            f"  Filter: {stats.get('bpf_filter', 'none')}",
            title="📊 Session Stats",
            border_style="cyan",
        ))

        summary = traffic_stats.get_summary()
        console.print(f"\n  Total bytes: {summary['total_bytes_human']}")
        console.print(f"  Unique source IPs: {summary['unique_src_ips']}")
        console.print(f"  Unique dest IPs: {summary['unique_dst_ips']}")

        if summary['protocols']:
            console.print("\n  [bold]Top Protocols:[/bold]")
            for proto, data in list(summary['protocols'].items())[:5]:
                console.print(f"    {proto}: {data['count']} pkts ({data['percentage']}%) - {data['bytes_human']}")

        alert_logger.print_summary()
        sys.exit(0)

    signal.signal(signal.SIGINT, shutdown)

    if read_pcap:
        console.print(f"[bold]📁 Mode: Offline Analysis[/bold]")
        capture.read_pcap(read_pcap)
        shutdown()
    else:
        console.print(f"[bold]🔴 Mode: Live Capture[/bold]")
        capture.start_live_capture(count=count, timeout=timeout)
        if timeout or count:
            shutdown()


@click.command()
@click.option("-i", "--interface", default="", help="Network interface to capture on")
@click.option("-r", "--read-pcap", default="", help="Read from .pcap file (offline analysis)")
@click.option("-f", "--filter", "bpf_filter", default="", help="BPF filter string")
@click.option("-c", "--count", default=0, help="Number of packets to capture (0=unlimited)")
@click.option("-t", "--timeout", default=0, help="Capture timeout in seconds (0=unlimited)")
@click.option("-o", "--output", default="", help="Output .pcap file path")
@click.option("--config", default="config.yaml", help="Path to config file")
@click.option("--rules", default="rules.yaml", help="Path to rules file")
@click.option("--no-alerts", is_flag=True, help="Disable security alerts")
@click.option("--stats-only", is_flag=True, help="Only show statistics, no packet details")
@click.option("--list-interfaces", is_flag=True, help="List available network interfaces")
@click.option("-v", "--verbose", is_flag=True, help="Verbose output")
@click.option("--web", is_flag=True, help="Start Web Dashboard (FastAPI + React)")
@click.option("--host", default="127.0.0.1", help="Web server host (default: 127.0.0.1)")
@click.option("--port", default=8000, help="Web server port (default: 8000)")
def main(
    interface, read_pcap, bpf_filter, count, timeout,
    output, config, rules, no_alerts, stats_only,
    list_interfaces, verbose, web, host, port,
):
    """Py_nsm - Network Security Monitor & Packet Analyzer"""
    print_banner()

    if list_interfaces:
        interfaces = PacketCapture.list_interfaces()
        console.print("[bold]Available Network Interfaces:[/bold]")
        for i, iface in enumerate(interfaces, 1):
            console.print(f"  {i}. {iface}")
        return

    if web:
        console.print("[bold]🌐 Mode: Web Dashboard[/bold]")
        run_web_server(host, port, config)
    else:
        console.print("[bold]💻 Mode: CLI[/bold]")
        run_cli_mode(
            interface, read_pcap, bpf_filter, count, timeout,
            output, config, rules, no_alerts, stats_only, verbose,
        )


if __name__ == "__main__":
    main()
