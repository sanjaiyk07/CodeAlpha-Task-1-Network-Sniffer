# Task 1 — Basic Network Sniffer

## Objective
Capture packets and display timestamp, source/destination IP, protocol, ports, packet size, DNS query names, and a short payload preview.

## Requirements
- Python 3.10+
- Scapy (`pip install -r requirements.txt`)
- Windows: install Npcap from its official website; then open PowerShell as Administrator.
- Linux/macOS: packet capture may require `sudo`.

## Find your interface
```bash
python -c "from scapy.all import get_if_list; print(get_if_list())"
```

## Run
```bash
python sniffer.py --count 30
python sniffer.py --count 20 --filter "udp port 53"
python sniffer.py --interface "Wi-Fi" --count 50 --filter "ip"
```
Use the exact interface name printed by Scapy. The interface name varies by computer.

## Expected output (illustrative only)
```text
[2026-12-26 18:30:01] UDP | 192.168.1.10:53521 -> 8.8.8.8:53 | 72 bytes
  DNS query: example.com
```

## Notes
- HTTPS application data is encrypted; this tool does not decrypt it.
- A payload preview may contain sensitive data on unencrypted protocols. Keep captures private.
- Capture only traffic you are authorized to inspect.
