"""
Basic Network Sniffer — CodeAlpha Task 1
Use only on networks/interfaces you own or are authorized to monitor.
"""
import argparse
from datetime import datetime
from scapy.all import sniff, IP, IPv6, TCP, UDP, ICMP, DNS, DNSQR, Raw, conf

def protocol_name(packet):
    if packet.haslayer(TCP): return "TCP"
    if packet.haslayer(UDP): return "UDP"
    if packet.haslayer(ICMP): return "ICMP"
    if packet.haslayer(DNS): return "DNS"
    if packet.haslayer(IPv6): return "IPv6"
    if packet.haslayer(IP): return "IP"
    return "OTHER"

def handle_packet(packet):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    if packet.haslayer(IP):
        src, dst = packet[IP].src, packet[IP].dst
    elif packet.haslayer(IPv6):
        src, dst = packet[IPv6].src, packet[IPv6].dst
    else:
        src = dst = "Non-IP"

    proto = protocol_name(packet)
    sport = dport = "-"
    if packet.haslayer(TCP):
        sport, dport = packet[TCP].sport, packet[TCP].dport
    elif packet.haslayer(UDP):
        sport, dport = packet[UDP].sport, packet[UDP].dport

    print(f"\n[{timestamp}] {proto} | {src}:{sport} -> {dst}:{dport} | {len(packet)} bytes")

    if packet.haslayer(DNSQR):
        try:
            query = packet[DNSQR].qname.decode(errors="replace").rstrip(".")
            print(f"  DNS query: {query}")
        except Exception:
            pass

    # Show only a small printable preview. HTTPS/TLS payloads are encrypted.
    if packet.haslayer(Raw):
        raw = bytes(packet[Raw].load)
        preview = "".join(chr(b) if 32 <= b < 127 else "." for b in raw[:80])
        if preview:
            print(f"  Payload preview (first 80 bytes): {preview}")

def main():
    parser = argparse.ArgumentParser(description="Capture and summarize packets on an authorized interface.")
    parser.add_argument("-i", "--interface", help="Interface name; omit to use Scapy's default")
    parser.add_argument("-c", "--count", type=int, default=30, help="Number of packets (default: 30)")
    parser.add_argument("-f", "--filter", default="ip or ip6", help='BPF filter, e.g. "udp port 53"')
    args = parser.parse_args()

    if args.count < 1:
        parser.error("--count must be at least 1")

    print("CodeAlpha Basic Network Sniffer")
    print("Authorized monitoring only. Press Ctrl+C to stop.")
    print(f"Interface: {args.interface or conf.iface} | Filter: {args.filter} | Count: {args.count}")
    try:
        sniff(iface=args.interface, filter=args.filter, prn=handle_packet,
              store=False, count=args.count)
    except PermissionError:
        print("Permission denied. Run terminal as Administrator/root.")
    except OSError as exc:
        print(f"Capture error: {exc}")
        print("On Windows, install Npcap and select the correct interface.")
    except KeyboardInterrupt:
        print("\nCapture stopped.")

if __name__ == "__main__":
    main()
