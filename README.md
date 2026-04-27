Network Scanner (ARP-based)
A Python tool for discovering active devices on a local subnet via ARP. Uses a thread pool to scan a full /24 in a few seconds.
Features

Concurrent scanning with ThreadPoolExecutor
Raw ARP packets via Scapy (Layer 2)
Standard CIDR input (192.168.1.0/24, etc.)
CLI interface built with argparse

Stack

Python 3.x, Scapy, ipaddress, concurrent.futures

Prerequisites
Requires root/administrator privileges to send raw packets.
Installation
bashgit clone https://github.com/your-repo/network-scanner
cd network-scanner
pip install scapy

Usage
bash# Basic scan
sudo python3 scanner.py 192.168.1.0/24

# Custom thread count
sudo python3 scanner.py 10.0.0.0/24 --threads 100
Output
Scanning 192.168.1.0/24 (254 hosts)...
192.168.1.1        00:11:22:33:44:55
192.168.1.15       AA:BB:CC:DD:EE:FF
192.168.1.22       11:22:33:44:55:66
3 device(s) found.
