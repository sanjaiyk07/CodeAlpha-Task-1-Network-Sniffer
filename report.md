# Task 1 Report — Basic Network Sniffer

**Student:** [Your name]  
**Internship:** CodeAlpha Cyber Security  
**Date:** [Date]

## Aim
To develop a Python program that captures network packets and summarizes basic packet information.

## Tools and technologies
Python 3, Scapy, Npcap (Windows packet-capture driver).

## Methodology
1. Installed Scapy and the required packet-capture driver.
2. Identified the correct network interface.
3. Captured a limited number of packets using a BPF filter.
4. Inspected IP addresses, protocol type, ports, DNS query names, and packet size.
5. Stopped capture after the configured packet count.

## Implementation
The `sniffer.py` script uses Scapy's `sniff()` function. A packet callback identifies common protocols and prints selected metadata. It displays only a short payload preview.

## Result
The program can display packet metadata and DNS queries for traffic visible on the selected interface. Add a screenshot of your own successful run here.

## Limitations
Encrypted HTTPS content cannot be read from a normal packet capture. Results depend on interface selection, permissions, and network visibility.

## Conclusion
The task demonstrates packet capture and basic protocol analysis using Python. Testing was limited to an authorized environment.
