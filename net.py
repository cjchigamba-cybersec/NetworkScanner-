from scapy.all import ARP, Ether, srp
import ipaddress
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
import argparse


def scan_single_ip(ip):
    try:
        packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=ip)
        result = srp(packet, timeout=1, verbose=False)[0]
        if result:
            return {
                'ip': result[0][1].psrc,
                'mac': result[0][1].hwsrc,
            }
        return None
    except (OSError, PermissionError):
        return None


def scan_network(network_range, max_threads=50):
    try:
        network = ipaddress.ip_network(network_range, strict=False)
    except ValueError as e:
        print(f"Invalid network range: {e}")
        return

    ip_list = [str(ip) for ip in network.hosts()]
    print(f"Scanning {network_range} ({len(ip_list)} hosts)...\n")

    devices = []
    with ThreadPoolExecutor(max_workers=max_threads) as executor:
        futures = {executor.submit(scan_single_ip, ip): ip for ip in ip_list}
        for future in as_completed(futures):
            result = future.result()
            if result:
                print(f"{result['ip']:<18} {result['mac']}")
                devices.append(result)

    print(f"\n{len(devices)} device(s) found.")


def main():
    parser = argparse.ArgumentParser(description='discover hosts on a local subnet')
    parser.add_argument('network', help='Target subnet, e.g. 192.168.1.0/24')
    parser.add_argument('-t', '--threads', type=int, default=50)
    args = parser.parse_args()

    try:
        scan_network(args.network, max_threads=args.threads)
    except KeyboardInterrupt:
        print("\nInterrupted.")
        sys.exit(0)
    except PermissionError:
        print("Permission denied — run with sudo.")
        sys.exit(1)


if __name__ == "__main__":
    scan_network("192.168.1.0/24")