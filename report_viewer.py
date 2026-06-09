#!/usr/bin/env python3
"""
Report Analyzer — Network Packet Analyzer
Reads a saved JSON report and prints a formatted human-readable summary.

Usage:
    python3 report_viewer.py report_20240601_143022.json
    python3 report_viewer.py report_20240601_143022.json --html
"""

import json
import sys
import argparse
from datetime import datetime


class Colors:
    RED    = '\033[91m'
    GREEN  = '\033[92m'
    YELLOW = '\033[93m'
    BLUE   = '\033[94m'
    CYAN   = '\033[96m'
    WHITE  = '\033[97m'
    BOLD   = '\033[1m'
    RESET  = '\033[0m'


COMMON_PORTS = {
    80: 'HTTP', 443: 'HTTPS', 22: 'SSH', 53: 'DNS',
    21: 'FTP',  23: 'Telnet', 3306: 'MySQL', 3389: 'RDP',
    4444: '⚠ Metasploit', 6667: '⚠ IRC/Botnet', 1337: '⚠ Backdoor',
}


def load_report(path):
    try:
        with open(path) as f:
            return json.load(f)
    except FileNotFoundError:
        print(f"{Colors.RED}File not found: {path}{Colors.RESET}")
        sys.exit(1)
    except json.JSONDecodeError as e:
        print(f"{Colors.RED}Invalid JSON: {e}{Colors.RESET}")
        sys.exit(1)


def duration_str(start, end):
    try:
        s = datetime.fromisoformat(start)
        e = datetime.fromisoformat(end)
        delta = int((e - s).total_seconds())
        return f"{delta // 60}m {delta % 60}s"
    except Exception:
        return "unknown"


def print_report(r):
    dur = duration_str(r.get('capture_start', ''), r.get('capture_end', ''))

    print(f"\n{Colors.CYAN}{Colors.BOLD}{'═'*60}")
    print(f"  NETWORK PACKET ANALYZER — REPORT")
    print(f"{'═'*60}{Colors.RESET}")
    print(f"  Start   : {r.get('capture_start','N/A')}")
    print(f"  End     : {r.get('capture_end','N/A')}")
    print(f"  Duration: {dur}")
    print(f"  Packets : {Colors.BOLD}{r.get('total_packets', 0)}{Colors.RESET}")

    # Protocol breakdown
    proto = r.get('protocol_count', {})
    if proto:
        print(f"\n{Colors.BOLD}  Protocol Breakdown:{Colors.RESET}")
        total = sum(proto.values()) or 1
        for p, c in sorted(proto.items(), key=lambda x: -x[1]):
            pct = c / total * 100
            bar = '█' * int(pct / 3)
            col = Colors.GREEN if p == 'TCP' else Colors.BLUE if p == 'UDP' else Colors.YELLOW
            print(f"    {col}{p:<6}{Colors.RESET}  {bar:<35} {c:>5}  ({pct:.1f}%)")

    # Top source IPs
    src_ips = r.get('top_src_ips', {})
    if src_ips:
        print(f"\n{Colors.BOLD}  Top Source IPs:{Colors.RESET}")
        for ip, count in sorted(src_ips.items(), key=lambda x: -x[1])[:8]:
            bar = '▪' * min(count, 30)
            print(f"    {Colors.CYAN}{ip:<18}{Colors.RESET}  {bar} {count}")

    # Top destination ports
    ports = r.get('top_dst_ports', {})
    if ports:
        print(f"\n{Colors.BOLD}  Top Destination Ports:{Colors.RESET}")
        for port_str, count in sorted(ports.items(), key=lambda x: -x[1])[:8]:
            port  = int(port_str)
            svc   = COMMON_PORTS.get(port, '')
            warn  = Colors.RED if '⚠' in svc else Colors.WHITE
            bar   = '▪' * min(count, 30)
            print(f"    {warn}{port:<8}{Colors.RESET}  {bar} {count}  {svc}")

    # Alerts
    alerts = r.get('alerts', [])
    if alerts:
        print(f"\n{Colors.RED}{Colors.BOLD}  ⚠  Security Alerts ({len(alerts)}):{Colors.RESET}")
        seen = set()
        for a in alerts:
            key = (a.get('type'), a.get('src_ip'))
            if key not in seen:
                print(f"    [{a.get('time','--:--:--')}]  "
                      f"{Colors.RED}{a.get('type','?'):20}{Colors.RESET}  "
                      f"{a.get('detail','')}")
                seen.add(key)

        # Risk rating
        critical = sum(1 for a in alerts if a.get('type') in ['SYN FLOOD', 'PORT SCAN', 'ICMP FLOOD'])
        if critical >= 3:
            risk = f"{Colors.RED}HIGH"
        elif critical >= 1:
            risk = f"{Colors.YELLOW}MEDIUM"
        else:
            risk = f"{Colors.GREEN}LOW"
        print(f"\n  Risk Rating : {Colors.BOLD}{risk}{Colors.RESET}")
    else:
        print(f"\n  {Colors.GREEN}✓  No security alerts recorded.{Colors.RESET}")
        print(f"  Risk Rating : {Colors.BOLD}{Colors.GREEN}LOW{Colors.RESET}")

    print(f"\n{Colors.CYAN}{'═'*60}{Colors.RESET}\n")


def export_html(r, out_path):
    """Export the report as a simple HTML file."""
    dur = duration_str(r.get('capture_start',''), r.get('capture_end',''))
    alerts = r.get('alerts', [])
    alert_rows = ''.join(
        f"<tr class='alert-row'><td>{a.get('time','')}</td><td>{a.get('type','')}</td>"
        f"<td>{a.get('detail','')}</td><td>{a.get('src_ip','')}</td></tr>"
        for a in alerts
    ) if alerts else "<tr><td colspan='4'>No alerts recorded</td></tr>"

    proto_rows = ''.join(
        f"<tr><td>{p}</td><td>{c}</td></tr>"
        for p, c in r.get('protocol_count', {}).items()
    )

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Packet Analyzer Report</title>
<style>
  body {{ font-family: monospace; background: #0d1117; color: #c9d1d9; padding: 2rem; }}
  h1   {{ color: #58a6ff; }}
  h2   {{ color: #79c0ff; margin-top: 2rem; }}
  table {{ border-collapse: collapse; width: 100%; margin-top: 0.5rem; }}
  th   {{ background: #161b22; color: #58a6ff; padding: 0.5rem 1rem; text-align: left; }}
  td   {{ padding: 0.4rem 1rem; border-bottom: 1px solid #21262d; }}
  .alert-row td {{ color: #f85149; }}
  .meta {{ color: #8b949e; margin-bottom: 0.3rem; }}
</style>
</head>
<body>
<h1>Network Packet Analyzer — Report</h1>
<p class="meta">Start: {r.get('capture_start','N/A')}</p>
<p class="meta">End:   {r.get('capture_end','N/A')}</p>
<p class="meta">Duration: {dur} | Total Packets: <strong>{r.get('total_packets',0)}</strong></p>

<h2>Protocol Breakdown</h2>
<table><tr><th>Protocol</th><th>Count</th></tr>{proto_rows}</table>

<h2>Security Alerts ({len(alerts)})</h2>
<table>
<tr><th>Time</th><th>Type</th><th>Detail</th><th>Source IP</th></tr>
{alert_rows}
</table>
</body></html>"""

    with open(out_path, 'w') as f:
        f.write(html)
    print(f"{Colors.GREEN}HTML report saved → {out_path}{Colors.RESET}")


def main():
    parser = argparse.ArgumentParser(description='View a saved packet analyzer JSON report.')
    parser.add_argument('report',  help='Path to the JSON report file')
    parser.add_argument('--html',  action='store_true', help='Also export an HTML version')
    args = parser.parse_args()

    r = load_report(args.report)
    print_report(r)

    if args.html:
        html_out = args.report.replace('.json', '.html')
        export_html(r, html_out)


if __name__ == '__main__':
    main()
