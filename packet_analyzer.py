#!/usr/bin/env python3
"""
Network Packet Analyzer
Author: Navneet Yadav
Description: A real-time network packet sniffer and analyzer that captures
             live traffic, detects suspicious patterns, and generates reports.
"""

import socket
import struct
import textwrap
import os
import sys
import time
import json
import argparse
from datetime import datetime
from collections import defaultdict


# ─────────────────────────────────────────────
#  ANSI Color Codes
# ─────────────────────────────────────────────
class Colors:
    RED     = '\033[91m'
    GREEN   = '\033[92m'
    YELLOW  = '\033[93m'
    BLUE    = '\033[94m'
    CYAN    = '\033[96m'
    WHITE   = '\033[97m'
    BOLD    = '\033[1m'
    RESET   = '\033[0m'


# ─────────────────────────────────────────────
#  Protocol Constants
# ─────────────────────────────────────────────
PROTOCOLS = {
    1:  'ICMP',
    6:  'TCP',
    17: 'UDP',
}

SUSPICIOUS_PORTS = {
    4444:  'Metasploit default listener',
    1337:  'Common backdoor port',
    31337: 'Elite/Back Orifice',
    6667:  'IRC (possible botnet C2)',
    23:    'Telnet (unencrypted)',
    21:    'FTP (unencrypted)',
    69:    'TFTP (often misused)',
}

COMMON_PORTS = {
    80:   'HTTP',
    443:  'HTTPS',
    22:   'SSH',
    53:   'DNS',
    3306: 'MySQL',
    5432: 'PostgreSQL',
    8080: 'HTTP-Alt',
    3389: 'RDP',
}


# ─────────────────────────────────────────────
#  Statistics Tracker
# ─────────────────────────────────────────────
class Stats:
    def __init__(self):
        self.total_packets    = 0
        self.protocol_count   = defaultdict(int)
        self.src_ip_count     = defaultdict(int)
        self.dst_ip_count     = defaultdict(int)
        self.port_count       = defaultdict(int)
        self.alerts           = []
        self.start_time       = datetime.now()

    def add_alert(self, alert_type, detail, src_ip=''):
        entry = {
            'time':       datetime.now().strftime('%H:%M:%S'),
            'type':       alert_type,
            'detail':     detail,
            'src_ip':     src_ip,
        }
        self.alerts.append(entry)
        return entry


# ─────────────────────────────────────────────
#  Packet Parsing Functions
# ─────────────────────────────────────────────
def parse_ethernet(raw_data):
    """Parse Ethernet frame header."""
    dest_mac, src_mac, eth_type = struct.unpack('! 6s 6s H', raw_data[:14])
    return {
        'dest_mac': format_mac(dest_mac),
        'src_mac':  format_mac(src_mac),
        'eth_type': socket.htons(eth_type),
        'payload':  raw_data[14:],
    }


def parse_ipv4(data):
    """Parse IPv4 packet header."""
    version_ihl = data[0]
    ihl = (version_ihl & 0xF) * 4
    ttl, proto, src, target = struct.unpack('! 8x B B 2x 4s 4s', data[:20])
    return {
        'version':  version_ihl >> 4,
        'ihl':      ihl,
        'ttl':      ttl,
        'protocol': proto,
        'src':      '.'.join(map(str, src)),
        'dst':      '.'.join(map(str, target)),
        'payload':  data[ihl:],
    }


def parse_tcp(data):
    """Parse TCP segment header."""
    src_port, dst_port, seq, ack, offset_flags = struct.unpack('! H H L L H', data[:14])
    offset = (offset_flags >> 12) * 4
    flags = {
        'URG': bool(offset_flags & 32),
        'ACK': bool(offset_flags & 16),
        'PSH': bool(offset_flags & 8),
        'RST': bool(offset_flags & 4),
        'SYN': bool(offset_flags & 2),
        'FIN': bool(offset_flags & 1),
    }
    return {
        'src_port': src_port,
        'dst_port': dst_port,
        'seq':      seq,
        'ack':      ack,
        'flags':    flags,
        'payload':  data[offset:],
    }


def parse_udp(data):
    """Parse UDP datagram header."""
    src_port, dst_port, length = struct.unpack('! H H 2x H', data[:8])
    return {
        'src_port': src_port,
        'dst_port': dst_port,
        'length':   length,
        'payload':  data[8:],
    }


def parse_icmp(data):
    """Parse ICMP message."""
    icmp_type, code, checksum = struct.unpack('! B B H', data[:4])
    icmp_types = {0: 'Echo Reply', 8: 'Echo Request', 3: 'Dest Unreachable', 11: 'TTL Exceeded'}
    return {
        'type':     icmp_type,
        'type_str': icmp_types.get(icmp_type, f'Type {icmp_type}'),
        'code':     code,
        'checksum': checksum,
        'payload':  data[4:],
    }


# ─────────────────────────────────────────────
#  Helper Functions
# ─────────────────────────────────────────────
def format_mac(raw_bytes):
    return ':'.join(map('{:02x}'.format, raw_bytes))


def format_multi_line(prefix, string, size=80):
    size -= len(prefix)
    if isinstance(string, bytes):
        string = ''.join(r'\x{:02x}'.format(byte) for byte in string)
    return '\n'.join([prefix + line for line in textwrap.wrap(string, size)])


def get_service(port):
    if port in SUSPICIOUS_PORTS:
        return f"⚠  {SUSPICIOUS_PORTS[port]}"
    return COMMON_PORTS.get(port, '')


def active_flags(flags_dict):
    return [f for f, v in flags_dict.items() if v]


# ─────────────────────────────────────────────
#  Threat Detection Engine
# ─────────────────────────────────────────────
class ThreatDetector:
    def __init__(self, stats):
        self.stats          = stats
        self.syn_tracker    = defaultdict(list)   # SYN flood detection
        self.icmp_tracker   = defaultdict(list)   # ICMP flood detection
        self.port_tracker   = defaultdict(set)    # Port scan detection

    def check_packet(self, ip, tcp=None, udp=None, icmp=None):
        alerts = []
        now = time.time()

        # ── Suspicious port check ──
        if tcp:
            for port in [tcp['src_port'], tcp['dst_port']]:
                if port in SUSPICIOUS_PORTS:
                    alerts.append(
                        self.stats.add_alert(
                            'SUSPICIOUS PORT',
                            f"Port {port} ({SUSPICIOUS_PORTS[port]}) → {ip['src']} ↔ {ip['dst']}",
                            ip['src']
                        )
                    )

            # ── SYN flood detection ──
            if tcp['flags']['SYN'] and not tcp['flags']['ACK']:
                self.syn_tracker[ip['src']].append(now)
                self.syn_tracker[ip['src']] = [t for t in self.syn_tracker[ip['src']] if now - t < 5]
                if len(self.syn_tracker[ip['src']]) > 20:
                    alerts.append(
                        self.stats.add_alert(
                            'SYN FLOOD',
                            f"{ip['src']} sent {len(self.syn_tracker[ip['src']])} SYN packets in 5s",
                            ip['src']
                        )
                    )

            # ── Port scan detection ──
            self.port_tracker[ip['src']].add(tcp['dst_port'])
            if len(self.port_tracker[ip['src']]) > 15:
                alerts.append(
                    self.stats.add_alert(
                        'PORT SCAN',
                        f"{ip['src']} scanned {len(self.port_tracker[ip['src']])} unique ports",
                        ip['src']
                    )
                )
                self.port_tracker[ip['src']] = set()

        # ── ICMP flood detection ──
        if icmp:
            self.icmp_tracker[ip['src']].append(now)
            self.icmp_tracker[ip['src']] = [t for t in self.icmp_tracker[ip['src']] if now - t < 3]
            if len(self.icmp_tracker[ip['src']]) > 10:
                alerts.append(
                    self.stats.add_alert(
                        'ICMP FLOOD',
                        f"{ip['src']} sent {len(self.icmp_tracker[ip['src']])} ICMP packets in 3s",
                        ip['src']
                    )
                )

        return alerts


# ─────────────────────────────────────────────
#  Display Functions
# ─────────────────────────────────────────────
def print_banner():
    banner = f"""
{Colors.CYAN}{Colors.BOLD}
╔══════════════════════════════════════════════════════════╗
║        Network Packet Analyzer v1.0                      ║
║        Author  : Navneet Yadav                           ║
║        Purpose : Real-time traffic capture & analysis    ║
╚══════════════════════════════════════════════════════════╝
{Colors.RESET}"""
    print(banner)


def print_packet(pkt_num, ip, tcp=None, udp=None, icmp=None, alerts=None, verbose=False):
    ts    = datetime.now().strftime('%H:%M:%S.%f')[:-3]
    proto = PROTOCOLS.get(ip['protocol'], str(ip['protocol']))

    # Color by protocol
    proto_color = {
        'TCP':  Colors.GREEN,
        'UDP':  Colors.BLUE,
        'ICMP': Colors.YELLOW,
    }.get(proto, Colors.WHITE)

    print(f"\n{Colors.BOLD}[#{pkt_num}]{Colors.RESET} {Colors.WHITE}{ts}{Colors.RESET}  "
          f"{proto_color}{proto:5}{Colors.RESET}  "
          f"{Colors.CYAN}{ip['src']:>15}{Colors.RESET} → "
          f"{Colors.CYAN}{ip['dst']:>15}{Colors.RESET}  "
          f"TTL:{ip['ttl']}")

    if tcp:
        flags_str = ' '.join(active_flags(tcp['flags'])) or 'NONE'
        service_s = get_service(tcp['src_port'])
        service_d = get_service(tcp['dst_port'])
        s_tag = f"  {Colors.RED}{service_s}{Colors.RESET}" if '⚠' in service_s else (f"  {Colors.WHITE}{service_s}{Colors.RESET}" if service_s else '')
        d_tag = f"  {Colors.RED}{service_d}{Colors.RESET}" if '⚠' in service_d else (f"  {Colors.WHITE}{service_d}{Colors.RESET}" if service_d else '')
        print(f"         TCP  Port {tcp['src_port']}{s_tag} → {tcp['dst_port']}{d_tag}  Flags:[{Colors.YELLOW}{flags_str}{Colors.RESET}]")

    if udp:
        service_d = get_service(udp['dst_port'])
        d_tag     = f"  ({service_d})" if service_d else ''
        print(f"         UDP  Port {udp['src_port']} → {udp['dst_port']}{d_tag}  Len:{udp['length']}")

    if icmp:
        print(f"         ICMP Type:{icmp['type_str']}  Code:{icmp['code']}")

    if verbose and tcp and tcp['payload']:
        try:
            decoded = tcp['payload'][:200].decode('utf-8', errors='replace')
            print(f"         {Colors.WHITE}Payload: {decoded[:100]}{Colors.RESET}")
        except Exception:
            pass

    if alerts:
        for a in alerts:
            print(f"         {Colors.RED}{Colors.BOLD}⚠  ALERT [{a['type']}]: {a['detail']}{Colors.RESET}")


def print_stats(stats):
    elapsed = (datetime.now() - stats.start_time).seconds
    print(f"\n{Colors.BOLD}{Colors.CYAN}{'═'*60}")
    print(f"  CAPTURE SUMMARY")
    print(f"{'═'*60}{Colors.RESET}")
    print(f"  Duration     : {elapsed}s")
    print(f"  Total Packets: {stats.total_packets}")
    print(f"\n  Protocol Breakdown:")
    for proto, count in sorted(stats.protocol_count.items(), key=lambda x: -x[1]):
        bar = '█' * min(count, 40)
        print(f"    {proto:<6} {bar} {count}")

    print(f"\n  Top Source IPs:")
    top_src = sorted(stats.src_ip_count.items(), key=lambda x: -x[1])[:5]
    for ip, count in top_src:
        print(f"    {ip:<18} {count} packets")

    print(f"\n  Top Destination Ports:")
    top_ports = sorted(stats.port_count.items(), key=lambda x: -x[1])[:5]
    for port, count in top_ports:
        svc = COMMON_PORTS.get(port, SUSPICIOUS_PORTS.get(port, ''))
        print(f"    {port:<8} {count} packets   {svc}")

    if stats.alerts:
        print(f"\n  {Colors.RED}{Colors.BOLD}Security Alerts ({len(stats.alerts)}):{Colors.RESET}")
        seen = set()
        for a in stats.alerts:
            key = (a['type'], a['src_ip'])
            if key not in seen:
                print(f"    [{a['time']}] {Colors.RED}{a['type']}{Colors.RESET}: {a['detail']}")
                seen.add(key)
    else:
        print(f"\n  {Colors.GREEN}No threats detected.{Colors.RESET}")

    print(f"{Colors.CYAN}{'═'*60}{Colors.RESET}")


def save_report(stats, filename=None):
    if not filename:
        filename = f"report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    report = {
        'capture_start':    stats.start_time.isoformat(),
        'capture_end':      datetime.now().isoformat(),
        'total_packets':    stats.total_packets,
        'protocol_count':   dict(stats.protocol_count),
        'top_src_ips':      dict(sorted(stats.src_ip_count.items(), key=lambda x: -x[1])[:10]),
        'top_dst_ports':    dict(sorted(stats.port_count.items(), key=lambda x: -x[1])[:10]),
        'alerts':           stats.alerts,
    }
    with open(filename, 'w') as f:
        json.dump(report, f, indent=2)
    print(f"\n{Colors.GREEN}Report saved → {filename}{Colors.RESET}")
    return filename


# ─────────────────────────────────────────────
#  Main Capture Loop
# ─────────────────────────────────────────────
def start_capture(packet_limit=0, verbose=False, save=False, report_file=None):
    if os.geteuid() != 0:
        print(f"{Colors.RED}Error: Run as root/sudo — raw sockets require elevated privileges.{Colors.RESET}")
        sys.exit(1)

    print_banner()
    print(f"{Colors.GREEN}Starting capture...  Ctrl+C to stop{Colors.RESET}")
    if packet_limit:
        print(f"Capturing {packet_limit} packets\n")
    else:
        print("Capturing until Ctrl+C\n")

    stats    = Stats()
    detector = ThreatDetector(stats)

    try:
        conn = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3))
    except AttributeError:
        # Fallback for systems without AF_PACKET (e.g., some macOS)
        try:
            conn = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
        except Exception as e:
            print(f"{Colors.RED}Socket error: {e}{Colors.RESET}")
            sys.exit(1)

    try:
        while True:
            raw_data, _ = conn.recvfrom(65535)
            stats.total_packets += 1

            try:
                eth = parse_ethernet(raw_data)
            except Exception:
                continue

            # Only handle IPv4 (eth_type 8)
            if eth['eth_type'] != 8:
                continue

            try:
                ip = parse_ipv4(eth['payload'])
            except Exception:
                continue

            proto_name = PROTOCOLS.get(ip['protocol'], 'OTHER')
            stats.protocol_count[proto_name] += 1
            stats.src_ip_count[ip['src']]    += 1
            stats.dst_ip_count[ip['dst']]    += 1

            tcp_data = udp_data = icmp_data = None
            alerts = []

            if ip['protocol'] == 6:   # TCP
                try:
                    tcp_data = parse_tcp(ip['payload'])
                    stats.port_count[tcp_data['dst_port']] += 1
                    alerts = detector.check_packet(ip, tcp=tcp_data)
                except Exception:
                    pass

            elif ip['protocol'] == 17:  # UDP
                try:
                    udp_data = parse_udp(ip['payload'])
                    stats.port_count[udp_data['dst_port']] += 1
                    alerts = detector.check_packet(ip, udp=udp_data)
                except Exception:
                    pass

            elif ip['protocol'] == 1:   # ICMP
                try:
                    icmp_data = parse_icmp(ip['payload'])
                    alerts = detector.check_packet(ip, icmp=icmp_data)
                except Exception:
                    pass

            print_packet(stats.total_packets, ip, tcp_data, udp_data, icmp_data, alerts, verbose)

            if packet_limit and stats.total_packets >= packet_limit:
                print(f"\n{Colors.YELLOW}Packet limit ({packet_limit}) reached.{Colors.RESET}")
                break

    except KeyboardInterrupt:
        print(f"\n\n{Colors.YELLOW}Capture stopped by user.{Colors.RESET}")

    finally:
        conn.close()
        print_stats(stats)
        if save:
            save_report(stats, report_file)


# ─────────────────────────────────────────────
#  CLI Entry Point
# ─────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(
        description='Network Packet Analyzer — Capture, analyze, and detect threats in real time.',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""\
          Examples:
            sudo python3 packet_analyzer.py
            sudo python3 packet_analyzer.py -n 100
            sudo python3 packet_analyzer.py -n 50 -v -s
            sudo python3 packet_analyzer.py -s -o my_report.json
        """)
    )
    parser.add_argument('-n', '--count',   type=int, default=0,    help='Number of packets to capture (0 = unlimited)')
    parser.add_argument('-v', '--verbose', action='store_true',    help='Show packet payload preview')
    parser.add_argument('-s', '--save',    action='store_true',    help='Save report to JSON after capture')
    parser.add_argument('-o', '--output',  type=str, default=None, help='Output filename for report (default: auto-named)')

    args = parser.parse_args()
    start_capture(
        packet_limit=args.count,
        verbose=args.verbose,
        save=args.save,
        report_file=args.output,
    )


if __name__ == '__main__':
    main()
