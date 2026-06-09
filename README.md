# 🛡️ Network Packet Analyzer

A real-time **network packet sniffer and threat detector** built in pure Python.  
Captures live traffic, parses TCP/UDP/ICMP packets, detects suspicious activity, and generates JSON reports.

> **Author:** Navneet Yadav  
> **Stack:** Python 3 · Raw Sockets · No external dependencies  
> **Platform:** Linux / macOS

---

## 📌 Features

| Feature | Description |
|---|---|
| 🔍 Live Packet Capture | Captures all IPv4 traffic on the network interface |
| 📊 Protocol Parsing | Full TCP, UDP, ICMP header dissection |
| ⚠️ Threat Detection | SYN flood, Port scan, ICMP flood, Suspicious ports |
| 🎨 Color-coded Output | Real-time terminal display with protocol color coding |
| 📄 JSON Reports | Save capture summaries for later analysis |
| 🖥️ HTML Export | Convert reports to HTML for presentation |
| 🎮 Demo Mode | Simulate packet capture without root/hardware |

---

## 📁 Project Structure

```
network-packet-analyzer/
├── packet_analyzer.py    # Main capture engine (requires sudo)
├── demo.py               # Demo/simulation mode (no root needed)
├── report_viewer.py      # View & export saved JSON reports
├── sample_report.json    # Example report for testing
├── requirements.txt      # Dependencies (all stdlib)
├── docs/
│   └── architecture.md   # Technical documentation
└── README.md
```

---

## 🚀 Quick Start

### 1. Clone the repository
```bash
git clone https://github.com/YOUR_USERNAME/network-packet-analyzer.git
cd network-packet-analyzer
```

### 2. Run the demo (no root needed)
```bash
python3 demo.py
```

### 3. Simulate an attack scenario
```bash
python3 demo.py --attack --count 60
```

### 4. Run the real analyzer (Linux/macOS, requires root)
```bash
sudo python3 packet_analyzer.py
```

---

## 🖥️ Usage

### `packet_analyzer.py` — Live Capture

```bash
# Capture packets until Ctrl+C
sudo python3 packet_analyzer.py

# Capture exactly 100 packets
sudo python3 packet_analyzer.py -n 100

# Verbose mode (show payload preview)
sudo python3 packet_analyzer.py -n 50 -v

# Save a JSON report after capture
sudo python3 packet_analyzer.py -n 100 -s

# Save report with custom filename
sudo python3 packet_analyzer.py -n 200 -s -o my_capture.json
```

| Flag | Description |
|---|---|
| `-n N` | Capture N packets (0 = unlimited) |
| `-v` | Show TCP payload preview |
| `-s` | Save JSON report on exit |
| `-o FILE` | Output filename for report |

---

### `demo.py` — Simulation Mode

```bash
python3 demo.py                      # 40 normal packets
python3 demo.py --attack             # Inject attack mid-capture
python3 demo.py --count 80 --attack  # 80 packets with attack
python3 demo.py --delay 0.5          # Slower playback
```

---

### `report_viewer.py` — View Saved Reports

```bash
# View a report in the terminal
python3 report_viewer.py sample_report.json

# View + export to HTML
python3 report_viewer.py sample_report.json --html
```

---

## 🔍 Threat Detection

The analyzer includes a real-time threat detection engine with 4 detection rules:

### 1. SYN Flood Detection
Triggers when a single source IP sends **> 20 SYN packets in 5 seconds** — a classic TCP-based DoS attack.

### 2. Port Scan Detection
Triggers when a source IP connects to **> 15 unique destination ports** — typical reconnaissance behavior.

### 3. ICMP Flood Detection
Triggers when a source IP sends **> 10 ICMP packets in 3 seconds** — used in ping flood / Smurf attacks.

### 4. Suspicious Port Detection
Alerts on traffic to/from known dangerous ports:

| Port | Threat |
|---|---|
| 4444 | Metasploit default listener |
| 1337 | Common backdoor |
| 6667 | IRC (possible botnet C2) |
| 23 | Telnet (unencrypted protocol) |
| 21 | FTP (unencrypted protocol) |
| 69 | TFTP (commonly misused) |
| 31337 | Back Orifice RAT |

---

## 📊 Sample Output

```
╔══════════════════════════════════════════════════════════╗
║        Network Packet Analyzer v1.0                      ║
║        Author  : Navneet Yadav                           ║
╚══════════════════════════════════════════════════════════╝

[#1]  14:30:22.183   TCP    192.168.1.10  →    142.250.80.46   TTL:64
         TCP  Port 54821 → 443  (HTTPS)  Flags:[ACK PSH]

[#2]  14:30:22.441   UDP    10.0.0.5      →    8.8.8.8         TTL:64
         UDP  Port 51234 → 53  (DNS)

[#3]  14:30:23.112   TCP    45.33.32.156  →   192.168.1.10    TTL:128
         TCP  Port 60001 → 4444  (⚠ Metasploit default listener)  Flags:[SYN ACK]
         ⚠  ALERT [SUSPICIOUS PORT]: Port 4444 (Metasploit default listener)
```

---

## 📄 JSON Report Format

```json
{
  "capture_start": "2025-06-01T14:30:22",
  "capture_end":   "2025-06-01T14:35:47",
  "total_packets": 312,
  "protocol_count": { "TCP": 218, "UDP": 71, "ICMP": 23 },
  "top_src_ips":    { "192.168.1.10": 87, "45.33.32.156": 54 },
  "top_dst_ports":  { "443": 104, "80": 67, "4444": 12 },
  "alerts": [
    {
      "time":   "14:32:11",
      "type":   "PORT SCAN",
      "detail": "45.33.32.156 scanned 18 unique ports in 3s",
      "src_ip": "45.33.32.156"
    }
  ]
}
```

---

## 🛠️ How It Works

```
Raw Socket (AF_PACKET)
       │
       ▼
 Ethernet Frame Parser
       │
       ▼
  IPv4 Header Parser
  (src IP, dst IP, TTL, protocol)
       │
   ┌───┴──────────┬───────────┐
   ▼              ▼           ▼
TCP Parser    UDP Parser   ICMP Parser
   │              │           │
   └──────────────┴───────────┘
                  │
                  ▼
       Threat Detection Engine
       (SYN flood, port scan,
        ICMP flood, bad ports)
                  │
                  ▼
       Terminal Display + JSON Report
```

1. A **raw socket** captures all packets from the network interface at layer 2
2. **Ethernet frame** is parsed to extract the IPv4 payload
3. **IPv4 header** is dissected to get source/destination IPs, TTL, and protocol
4. Based on protocol number, **TCP/UDP/ICMP parsers** extract port numbers, flags, etc.
5. The **Threat Detection Engine** runs rule-based checks on every packet
6. Results are displayed in color-coded terminal output and optionally saved as JSON

---

## ⚙️ Requirements

- **Python 3.7+**
- **Linux or macOS** (raw sockets not available on Windows without WinPcap)
- **Root/sudo** for live capture (demo mode works without root)
- No external pip packages required — 100% Python standard library

---

## 📚 Concepts Demonstrated

- Raw socket programming in Python
- Network protocol parsing (Ethernet, IPv4, TCP, UDP, ICMP)
- Real-time threat detection algorithms
- Binary data unpacking with `struct`
- CLI tool design with `argparse`
- JSON-based reporting pipeline

---

## 🔮 Possible Enhancements

- [ ] Flask web dashboard with live charts
- [ ] Scapy integration for packet crafting / injection testing
- [ ] GeoIP lookup for source IPs
- [ ] Email/Slack alerts for threat events
- [ ] PCAP file export (Wireshark compatible)
- [ ] Machine learning anomaly detection

---

## ⚖️ Legal Notice

This tool is intended for **educational purposes and authorized network testing only**.  
Always obtain proper written permission before analyzing network traffic on any network you do not own.  
Unauthorized packet capture may violate local laws and regulations.

---

## 📄 License

MIT License — free to use, modify, and distribute with attribution.

---

## 🙋 Author

**Navneet Yadav**  
BCA Graduate · Cybersecurity Researcher  
[GitHub](https://github.com/YOUR_USERNAME) · [Portfolio](https://YOUR_PORTFOLIO_URL)
