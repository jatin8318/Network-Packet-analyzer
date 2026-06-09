# Technical Architecture — Network Packet Analyzer

## Overview

The analyzer operates at **Layer 2 (Data Link)** using raw sockets, giving it visibility into all IPv4 traffic passing through the network interface — not just traffic destined for the host.

---

## Component Breakdown

### 1. Packet Capture Layer (`socket.AF_PACKET`)

```python
conn = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3))
raw_data, _ = conn.recvfrom(65535)
```

- `AF_PACKET` — binds directly to the network device driver
- `SOCK_RAW` — bypasses OS transport layer processing
- `ntohs(3)` — ETH_P_ALL, captures all Ethernet protocols
- Requires `CAP_NET_RAW` capability (root/sudo)

---

### 2. Protocol Parsing Pipeline

Each parser uses Python's `struct.unpack` to extract fields from binary data:

#### Ethernet Frame (14 bytes)
```
Offset  Length  Field
0       6       Destination MAC
6       6       Source MAC
12      2       EtherType (0x0800 = IPv4)
14      ∞       Payload
```

#### IPv4 Header (20 bytes minimum)
```
Offset  Length  Field
0       1       Version + IHL
1       1       DSCP + ECN
2       2       Total Length
4       2       Identification
6       2       Flags + Fragment Offset
8       1       TTL
9       1       Protocol (6=TCP, 17=UDP, 1=ICMP)
10      2       Header Checksum
12      4       Source IP
16      4       Destination IP
20      ∞       Options + Payload
```

#### TCP Header (20 bytes minimum)
```
Offset  Length  Field
0       2       Source Port
2       2       Destination Port
4       4       Sequence Number
8       4       Acknowledgment Number
12      2       Data Offset + Flags (URG ACK PSH RST SYN FIN)
14      2       Window Size
16      2       Checksum
18      2       Urgent Pointer
20      ∞       Options + Payload
```

#### UDP Header (8 bytes)
```
Offset  Length  Field
0       2       Source Port
2       2       Destination Port
4       2       Length
6       2       Checksum
8       ∞       Payload
```

#### ICMP Header (4 bytes)
```
Offset  Length  Field
0       1       Type (8=Request, 0=Reply, 3=Unreachable)
1       1       Code
2       2       Checksum
4       ∞       Payload
```

---

## 3. Threat Detection Engine

### SYN Flood Detection
Uses a **sliding window counter** per source IP:
- Tracks timestamps of SYN-only packets (SYN=1, ACK=0)
- Window: 5 seconds
- Threshold: > 20 SYN packets → ALERT

### Port Scan Detection
Uses a **set accumulator** per source IP:
- Tracks unique destination ports from each source
- Resets after each alert to avoid repeated alerts
- Threshold: > 15 unique ports → ALERT

### ICMP Flood Detection
Same sliding window as SYN flood:
- Window: 3 seconds
- Threshold: > 10 ICMP packets → ALERT

### Suspicious Port Detection
Static lookup against a known-bad port dictionary:
- Checked against both source and destination ports of each TCP packet
- Immediate alert, no threshold required

---

## 4. Statistics Tracking

`Stats` class maintains:
- `total_packets` — running packet count
- `protocol_count` — defaultdict, incremented per packet
- `src_ip_count` — defaultdict, for top talkers analysis
- `dst_ip_count` — defaultdict, for top targets analysis
- `port_count` — defaultdict, destination port frequency
- `alerts` — list of alert dicts with timestamp, type, detail, src_ip

---

## 5. Report Generation

Reports are serialized to JSON using `json.dump`:

```python
report = {
    'capture_start':  stats.start_time.isoformat(),
    'capture_end':    datetime.now().isoformat(),
    'total_packets':  stats.total_packets,
    'protocol_count': dict(stats.protocol_count),
    'top_src_ips':    dict(sorted(..., key=lambda x: -x[1])[:10]),
    'top_dst_ports':  dict(sorted(..., key=lambda x: -x[1])[:10]),
    'alerts':         stats.alerts,
}
```

HTML export in `report_viewer.py` generates a single-file HTML page with embedded CSS styled for dark terminal aesthetics.

---

## Security Considerations

- The analyzer is **read-only** — it never injects or modifies packets
- Raw socket capture on a switched network only sees traffic to/from the host (or broadcast/multicast), unless the interface is in **promiscuous mode**
- Root privileges are required; the tool immediately drops to capture and does not retain elevated state beyond socket creation
- All parsed data stays in memory — no disk writes unless `-s` flag is explicitly passed
