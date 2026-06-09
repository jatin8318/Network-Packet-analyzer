#!/usr/bin/env python3
"""
Demo Mode — Network Packet Analyzer
Simulates realistic packet capture output without needing root/raw sockets.
Perfect for screenshots, testing, and portfolio demonstrations.

Usage:
    python3 demo.py
    python3 demo.py --attack     # Simulate attack scenarios
    python3 demo.py --count 30   # Capture N simulated packets
"""

import time
import random
import argparse
import json
from datetime import datetime
from collections import defaultdict


# ─────────────────────────────────────────────
#  Colors
# ─────────────────────────────────────────────
class Colors:
    RED    = '\033[91m'
    GREEN  = '\033[92m'
    YELLOW = '\033[93m'
    BLUE   = '\033[94m'
    CYAN   = '\033[96m'
    WHITE  = '\033[97m'
    BOLD   = '\033[1m'
    RESET  = '\033[0m'


# ─────────────────────────────────────────────
#  Simulated Data
# ─────────────────────────────────────────────
NORMAL_IPS = [
    '192.168.1.10', '192.168.1.15', '192.168.1.22',
    '10.0.0.5',     '10.0.0.12',   '172.16.0.3',
]
EXTERNAL_IPS = [
    '8.8.8.8',      '1.1.1.1',     '142.250.80.46',
    '104.21.14.188','185.60.216.35','151.101.1.140',
]
ATTACKER_IPS = ['45.33.32.156', '198.51.100.77', '203.0.113.42']

NORMAL_TRAFFIC = [
    {'proto':'TCP',  'sport':random.randint(49152,65535), 'dport':443,  'flags':['ACK','PSH'], 'service':'HTTPS'},
    {'proto':'TCP',  'sport':random.randint(49152,65535), 'dport':80,   'flags':['ACK'],       'service':'HTTP'},
    {'proto':'UDP',  'sport':random.randint(49152,65535), 'dport':53,   'flags':[],            'service':'DNS'},
    {'proto':'TCP',  'sport':random.randint(49152,65535), 'dport':22,   'flags':['ACK'],       'service':'SSH'},
    {'proto':'TCP',  'sport':random.randint(49152,65535), 'dport':8080, 'flags':['SYN'],       'service':'HTTP-Alt'},
    {'proto':'ICMP', 'sport':0,                           'dport':0,    'flags':[],            'service':'Echo Request'},
    {'proto':'UDP',  'sport':random.randint(49152,65535), 'dport':443,  'flags':[],            'service':'QUIC/HTTPS'},
]

ATTACK_SCENARIOS = [
    {'name':'SYN Flood',        'proto':'TCP',  'dport':80,   'flags':['SYN'],        'repeat':25, 'alert':'SYN FLOOD',        'detail':'SYN flood detected — 25 SYN packets in 2s'},
    {'name':'Port Scan',        'proto':'TCP',  'dport':None, 'flags':['SYN'],        'repeat':20, 'alert':'PORT SCAN',        'detail':'Port scan detected — 20 unique ports in 3s'},
    {'name':'Metasploit Shell', 'proto':'TCP',  'dport':4444, 'flags':['SYN','ACK'],  'repeat':1,  'alert':'SUSPICIOUS PORT',  'detail':'Port 4444 (Metasploit default listener)'},
    {'name':'Telnet Access',    'proto':'TCP',  'dport':23,   'flags':['SYN'],        'repeat':1,  'alert':'SUSPICIOUS PORT',  'detail':'Port 23 (Telnet — unencrypted)'},
    {'name':'ICMP Flood',       'proto':'ICMP', 'dport':0,    'flags':[],             'repeat':15, 'alert':'ICMP FLOOD',       'detail':'ICMP flood detected — 15 pings in 3s'},
]


def print_banner():
    print(f"""
{Colors.CYAN}{Colors.BOLD}
╔══════════════════════════════════════════════════════════╗
║        Network Packet Analyzer v1.0  [DEMO MODE]         ║
║        Author  : Navneet Yadav                           ║
║        Purpose : Real-time traffic capture & analysis    ║
╚══════════════════════════════════════════════════════════╝
{Colors.RESET}""")


def random_ttl():
    return random.choice([64, 64, 64, 128, 128, 255])


def print_packet(num, src, dst, proto, sport, dport, flags, service='', alerts=None, icmp_type=''):
    ts = datetime.now().strftime('%H:%M:%S.%f')[:-3]

    proto_color = {'TCP': Colors.GREEN, 'UDP': Colors.BLUE, 'ICMP': Colors.YELLOW}.get(proto, Colors.WHITE)

    print(f"\n{Colors.BOLD}[#{num}]{Colors.RESET} {Colors.WHITE}{ts}{Colors.RESET}  "
          f"{proto_color}{proto:5}{Colors.RESET}  "
          f"{Colors.CYAN}{src:>15}{Colors.RESET} → "
          f"{Colors.CYAN}{dst:>15}{Colors.RESET}  "
          f"TTL:{random_ttl()}")

    if proto == 'TCP':
        flag_str = ' '.join(flags) or 'NONE'
        svc_tag = ''
        if service:
            svc_col = Colors.RED if dport in [4444, 1337, 23, 21, 69] else Colors.WHITE
            svc_tag = f"  {svc_col}({service}){Colors.RESET}"
        print(f"         TCP  Port {sport} → {dport}{svc_tag}  Flags:[{Colors.YELLOW}{flag_str}{Colors.RESET}]")

    elif proto == 'UDP':
        svc_tag = f"  ({service})" if service else ''
        print(f"         UDP  Port {sport} → {dport}{svc_tag}")

    elif proto == 'ICMP':
        print(f"         ICMP Type:{icmp_type or 'Echo Request'}  Code:0")

    if alerts:
        for a in alerts:
            print(f"         {Colors.RED}{Colors.BOLD}⚠  ALERT [{a['type']}]: {a['detail']}{Colors.RESET}")


def run_demo(count=50, attack_mode=False, delay=0.3):
    print_banner()
    mode_str = f"{Colors.RED}ATTACK SIMULATION{Colors.RESET}" if attack_mode else f"{Colors.GREEN}Normal Traffic{Colors.RESET}"
    print(f"  Mode   : {mode_str}")
    print(f"  Packets: {count if count else 'Unlimited'}")
    print(f"  Press Ctrl+C to stop\n")
    time.sleep(1)

    stats = {
        'total': 0,
        'protocols': defaultdict(int),
        'alerts': [],
    }

    pkt_num = 0
    attack_injected = False

    try:
        while True:
            pkt_num += 1
            stats['total'] += 1

            # Inject attack scenario midway
            if attack_mode and not attack_injected and pkt_num > count // 3:
                attack_injected = True
                attacker = random.choice(ATTACKER_IPS)
                victim   = random.choice(NORMAL_IPS)
                scenario = random.choice(ATTACK_SCENARIOS)

                print(f"\n{Colors.RED}{Colors.BOLD}{'─'*58}")
                print(f"  ⚠  ATTACK SCENARIO: {scenario['name']}")
                print(f"{'─'*58}{Colors.RESET}")

                scan_ports = random.sample(range(1, 1024), min(scenario['repeat'], 20))
                for i in range(min(scenario['repeat'], 20)):
                    pkt_num += 1
                    dport   = scan_ports[i] if scenario['dport'] is None else scenario['dport']
                    sport   = random.randint(49152, 65535)
                    alert   = [{'type': scenario['alert'], 'detail': scenario['detail']}] if i == scenario['repeat'] - 1 else []
                    print_packet(pkt_num, attacker, victim, scenario['proto'], sport, dport, scenario['flags'],
                                 service=scenario.get('service',''), alerts=alert)
                    stats['protocols'][scenario['proto']] += 1
                    if alert:
                        stats['alerts'].append({'type': scenario['alert'], 'detail': scenario['detail'], 'src': attacker})
                    time.sleep(delay * 0.3)

                print(f"\n{Colors.YELLOW}  ↳ Attack burst ended. Resuming normal traffic...{Colors.RESET}")
                continue

            # Normal traffic packet
            t = random.choice(NORMAL_TRAFFIC)
            src = random.choice(NORMAL_IPS)
            dst = random.choice(EXTERNAL_IPS)
            sport = random.randint(49152, 65535)
            dport = t['dport']
            icmp_type = t.get('service', 'Echo Request') if t['proto'] == 'ICMP' else ''
            print_packet(pkt_num, src, dst, t['proto'], sport, dport, t['flags'],
                         service=t.get('service',''), icmp_type=icmp_type)
            stats['protocols'][t['proto']] += 1

            if count and pkt_num >= count:
                break

            time.sleep(delay + random.uniform(0, 0.2))

    except KeyboardInterrupt:
        print(f"\n\n{Colors.YELLOW}Demo stopped.{Colors.RESET}")

    # Summary
    elapsed = pkt_num * delay
    print(f"\n{Colors.BOLD}{Colors.CYAN}{'═'*58}")
    print(f"  DEMO CAPTURE SUMMARY")
    print(f"{'═'*58}{Colors.RESET}")
    print(f"  Total Packets  : {stats['total']}")
    print(f"\n  Protocol Breakdown:")
    for p, c in sorted(stats['protocols'].items(), key=lambda x: -x[1]):
        bar = '█' * min(c, 30)
        print(f"    {p:<6} {bar} {c}")

    if stats['alerts']:
        print(f"\n  {Colors.RED}{Colors.BOLD}Security Alerts ({len(stats['alerts'])}):{Colors.RESET}")
        for a in stats['alerts']:
            print(f"    ⚠  [{a['type']}] {a['detail']}  ← {a['src']}")
    else:
        print(f"\n  {Colors.GREEN}No threats detected in this session.{Colors.RESET}")

    print(f"{Colors.CYAN}{'═'*58}{Colors.RESET}")
    print(f"\n{Colors.WHITE}Tip: Run the real analyzer with  sudo python3 packet_analyzer.py{Colors.RESET}")


def main():
    parser = argparse.ArgumentParser(description='Demo mode — simulates packet capture output.')
    parser.add_argument('--count',  type=int, default=40,          help='Number of packets to simulate (default: 40)')
    parser.add_argument('--attack', action='store_true',            help='Inject simulated attack scenario mid-capture')
    parser.add_argument('--delay',  type=float, default=0.25,      help='Delay between packets in seconds (default: 0.25)')
    args = parser.parse_args()
    run_demo(count=args.count, attack_mode=args.attack, delay=args.delay)


if __name__ == '__main__':
    main()
