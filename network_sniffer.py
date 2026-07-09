"""
Basic Network Sniffer
CodeAlpha Cyber Security Internship - Task 1

What this does:
    Captures live packets off the network interface and prints out the
    important bits - source/destination IP, protocol, ports, and a preview
    of the payload if there is one. Built with Scapy since it takes care
    of parsing the packet layers for us instead of hand-rolling raw sockets.

How to run it:
    You need admin/root rights to sniff traffic.

    Linux / macOS:
        sudo python3 network_sniffer.py
        sudo python3 network_sniffer.py -i eth0 -c 50
        sudo python3 network_sniffer.py -f "tcp port 80"

    Windows (run terminal as Administrator, Npcap must be installed):
        python network_sniffer.py

Notes:
    - Only run this on networks / machines you own or have permission to
      monitor. Capturing traffic on a network you don't control is not okay.
    - This was built for a learning exercise, so it keeps things readable
      rather than trying to squeeze out max performance.
"""

import argparse
from datetime import datetime

from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw


# quick lookup so we don't print raw protocol numbers
PROTOCOL_NAMES = {
    1: "ICMP",
    6: "TCP",
    17: "UDP",
}

packet_count = 0


def get_payload_preview(packet, max_len=60):
    """Grab a short, printable slice of the payload so the terminal
    output doesn't turn into a wall of garbage bytes."""
    if not packet.haslayer(Raw):
        return None

    raw_bytes = bytes(packet[Raw].load)
    preview = raw_bytes[:max_len]

    # try to decode as text, fall back to hex if it's binary data
    try:
        text = preview.decode("utf-8")
        # strip out control characters that mess up the terminal
        text = "".join(ch if ch.isprintable() else "." for ch in text)
        return text
    except UnicodeDecodeError:
        return preview.hex()


def handle_packet(packet):
    global packet_count

    if not packet.haslayer(IP):
        return  # skip non-IP traffic (ARP etc.) to keep this simple

    packet_count += 1
    ip_layer = packet[IP]
    timestamp = datetime.now().strftime("%H:%M:%S")

    proto_num = ip_layer.proto
    proto_name = PROTOCOL_NAMES.get(proto_num, f"OTHER({proto_num})")

    src_port = dst_port = None
    if packet.haslayer(TCP):
        src_port = packet[TCP].sport
        dst_port = packet[TCP].dport
    elif packet.haslayer(UDP):
        src_port = packet[UDP].sport
        dst_port = packet[UDP].dport

    print(f"\n[{packet_count}] {timestamp}")
    print(f"    {ip_layer.src} -> {ip_layer.dst}  |  Protocol: {proto_name}")

    if src_port and dst_port:
        print(f"    Ports: {src_port} -> {dst_port}")

    if packet.haslayer(ICMP):
        print(f"    ICMP type: {packet[ICMP].type}")

    payload = get_payload_preview(packet)
    if payload:
        print(f"    Payload preview: {payload}")

    print(f"    Packet size: {len(packet)} bytes")


def main():
    parser = argparse.ArgumentParser(description="Basic Network Sniffer (CodeAlpha Task 1)")
    parser.add_argument("-i", "--interface", help="Network interface to sniff on (e.g. eth0, wlan0)")
    parser.add_argument("-c", "--count", type=int, default=0, help="Number of packets to capture (0 = run until stopped with Ctrl+C)")
    parser.add_argument("-f", "--filter", default="ip", help="BPF filter string, e.g. 'tcp port 80' (default: 'ip')")
    args = parser.parse_args()

    print("=" * 55)
    print(" Basic Network Sniffer - CodeAlpha Task 1")
    print("=" * 55)
    print(f"Interface : {args.interface or 'default'}")
    print(f"Filter    : {args.filter}")
    print(f"Count     : {'unlimited' if args.count == 0 else args.count}")
    print("Press Ctrl+C to stop.\n")

    try:
        sniff(
            iface=args.interface,
            filter=args.filter,
            prn=handle_packet,
            count=args.count if args.count > 0 else 0,
            store=False,
        )
    except PermissionError:
        print("\nPermission denied - try running with sudo/administrator rights.")
    except KeyboardInterrupt:
        pass
    finally:
        print(f"\nCapture stopped. Total packets analyzed: {packet_count}")


if __name__ == "__main__":
    main()
