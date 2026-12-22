#!/usr/bin/env python3
"""Regenerate samples/capture_demo.pcap (synthetic traffic; needs `pip install scapy`).

The capture contains a port scan, a packet flood, an HTTP probe with a scanner
User-Agent and DNS-tunnelling-style queries, all from reserved documentation
addresses. Run from the repository root:  python3 samples/make_demo_capture.py
"""
import random
from pathlib import Path

from scapy.all import DNS, DNSQR, IP, TCP, UDP, Raw, wrpcap

random.seed(3)
packets, clock = [], 1_794_000_000.0


def add(packet, delta):
    global clock
    clock += delta
    packet.time = clock
    packets.append(packet)


for port in range(20, 45):                       # port scan from 203.0.113.88
    add(IP(src="203.0.113.88", dst="192.0.2.10") / TCP(sport=40000 + port, dport=port, flags="S"), 0.05)
for i in range(130):                             # SYN flood to :443 from 203.0.113.89
    add(IP(src="203.0.113.89", dst="192.0.2.10") / TCP(sport=50000 + i, dport=443, flags="S"), 0.02)
add(IP(src="203.0.113.25", dst="192.0.2.10") / TCP(sport=41000, dport=80, flags="PA")
    / Raw(b"GET /.env HTTP/1.1\r\nHost: demo.example\r\nUser-Agent: Nikto/2.1.6\r\n\r\n"), 0.5)
for i in range(8):                               # DNS tunnelling-style queries
    label = "".join(random.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(40))
    add(IP(src="192.0.2.77", dst="192.0.2.53") / UDP(sport=5300 + i, dport=53)
        / DNS(rd=1, qd=DNSQR(qname=f"{label}.t.exfil-demo.example")), 0.3)

target = Path(__file__).with_name("capture_demo.pcap")
wrpcap(str(target), packets)
print(f"wrote {len(packets)} packets to {target}")
