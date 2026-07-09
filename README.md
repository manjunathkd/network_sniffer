# CodeAlpha Task 1 - Basic Network Sniffer

## Overview
This is a simple packet sniffer built in Python for the CodeAlpha Cyber
Security internship. It captures live network traffic and breaks each
packet down into readable info: source/destination IP addresses, the
protocol in use, ports (for TCP/UDP), and a short preview of the payload.

The goal of this task was to understand how data actually moves across a
network at the packet level, and to get comfortable with the structure of
IP/TCP/UDP/ICMP headers rather than just reading about them.

## Tools Used
- Python 3
- [Scapy](https://scapy.net/) - handles the low-level packet capture and
  parsing so the script can focus on presenting the data clearly

## Setup

```bash
pip install scapy
```

On Windows you'll also need [Npcap](https://npcap.com/) installed (check
"WinPcap API-compatible mode" during install).

## Usage

Sniffing requires elevated privileges since it opens a raw socket.

```bash
# Capture everything on the default interface until you hit Ctrl+C
sudo python3 network_sniffer.py

# Capture only 30 packets
sudo python3 network_sniffer.py -c 30

# Sniff a specific interface
sudo python3 network_sniffer.py -i eth0

# Apply a BPF filter (only HTTP traffic here)
sudo python3 network_sniffer.py -f "tcp port 80"
```

## Sample Output

```
[1] 14:32:07
    192.168.1.12 -> 142.250.72.14  |  Protocol: TCP
    Ports: 51322 -> 443
    Packet size: 66 bytes

[2] 14:32:07
    192.168.1.12 -> 192.168.1.1  |  Protocol: UDP
    Ports: 53421 -> 53
    Payload preview: ..codealpha..tech
    Packet size: 74 bytes
```

## What I Learned
- How IP headers carry source/destination info and how the protocol field
  (6 = TCP, 17 = UDP, 1 = ICMP) tells you what's riding on top of IP.
- The three-way handshake and general TCP vs UDP behavior looks a lot
  clearer once you can actually watch packets go by instead of just
  reading a diagram.
- Why encrypted traffic (HTTPS) shows readable headers but garbled/hex
  payloads - you can see who's talking to who, just not what they're saying.

## Disclaimer
Only run this on a network and device you own or have explicit permission
to monitor. Sniffing traffic on networks you don't control (e.g. public
Wi-Fi, a workplace network without authorization) is illegal in most
places and was not the intent behind this exercise.
