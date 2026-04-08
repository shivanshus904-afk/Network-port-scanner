"""
Network Port Scanner
Cybersecurity Project | Python
Scans a target host for open ports and identifies common services.

DISCLAIMER: Only scan systems you own or have explicit permission to scan.
"""

import socket
import concurrent.futures
import datetime
import sys
from typing import List, Tuple

# Common ports and their services
COMMON_SERVICES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 80: "HTTP", 110: "POP3", 143: "IMAP",
    443: "HTTPS", 445: "SMB", 3306: "MySQL", 3389: "RDP",
    5432: "PostgreSQL", 6379: "Redis", 8080: "HTTP-Alt",
    8443: "HTTPS-Alt", 27017: "MongoDB", 5900: "VNC",
    11211: "Memcached", 9200: "Elasticsearch",
}

# Port range presets
PORT_PRESETS = {
    "quick":  list(COMMON_SERVICES.keys()),
    "top100": list(range(1, 101)),
    "full":   list(range(1, 1025)),
}


def scan_port(host: str, port: int, timeout: float = 1.0) -> Tuple[int, bool, str]:
    """Attempt to connect to a single port. Returns (port, is_open, service_name)."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            service = COMMON_SERVICES.get(port, "Unknown")
            return port, True, service
    except (socket.timeout, ConnectionRefusedError, OSError):
        return port, False, ""


def resolve_host(host: str) -> str:
    """Resolve hostname to IP address."""
    try:
        return socket.gethostbyname(host)
    except socket.gaierror:
        return None


def scan_host(host: str, ports: List[int], max_workers: int = 100) -> List[Tuple[int, str]]:
    """Scan multiple ports concurrently. Returns list of (port, service) for open ports."""
    open_ports = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = {executor.submit(scan_port, host, port): port for port in ports}
        for future in concurrent.futures.as_completed(futures):
            port, is_open, service = future.result()
            if is_open:
                open_ports.append((port, service))
    return sorted(open_ports, key=lambda x: x[0])


def print_banner():
    print("""
╔══════════════════════════════════════════╗
║       Network Port Scanner               ║
║       Cybersecurity Tool | Python        ║
╚══════════════════════════════════════════╝
  DISCLAIMER: Only scan hosts you own or
  have explicit written permission to scan.
""")


def print_report(host: str, ip: str, ports_scanned: int,
                 open_ports: List[Tuple[int, str]], duration: float):
    print(f"\n{'='*50}")
    print(f"  Scan Report — {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"{'='*50}")
    print(f"  Target     : {host}")
    print(f"  IP Address : {ip}")
    print(f"  Ports scan : {ports_scanned}")
    print(f"  Scan time  : {duration:.2f} seconds")
    print(f"{'─'*50}")

    if open_ports:
        print(f"  Open Ports ({len(open_ports)} found):\n")
        print(f"  {'PORT':<8} {'SERVICE':<15} {'STATUS'}")
        print(f"  {'─'*35}")
        for port, service in open_ports:
            risk = ""
            if port in [21, 23, 3389, 5900]:
                risk = " ⚠ HIGH RISK"
            elif port in [80, 8080]:
                risk = " (unencrypted)"
            print(f"  {port:<8} {service:<15} OPEN{risk}")
    else:
        print("  No open ports found in the scanned range.")

    print(f"\n{'='*50}")

    # Security recommendations
    if open_ports:
        print("\n  Security Recommendations:")
        port_numbers = [p for p, _ in open_ports]
        if 23 in port_numbers:
            print("  ⚠  Telnet (23) is open — replace with SSH immediately")
        if 21 in port_numbers:
            print("  ⚠  FTP (21) is open — use SFTP/FTPS instead")
        if 3389 in port_numbers:
            print("  ⚠  RDP (3389) is open — restrict with VPN or firewall rule")
        if 80 in port_numbers and 443 not in port_numbers:
            print("  ℹ  HTTP (80) open but HTTPS (443) closed — enable SSL/TLS")
        if 22 in port_numbers:
            print("  ℹ  SSH (22) open — ensure key-based auth and disable root login")
        print()


def main():
    print_banner()

    host = input("Enter target hostname or IP (e.g. scanme.nmap.org): ").strip()
    if not host:
        print("No target provided. Exiting.")
        sys.exit(1)

    print(f"\nResolving {host}...")
    ip = resolve_host(host)
    if not ip:
        print(f"  [ERROR] Could not resolve hostname: {host}")
        sys.exit(1)
    print(f"  Resolved to: {ip}")

    print("\nSelect port range:")
    print("  1. Quick scan   — common 20 ports (fastest)")
    print("  2. Top 100      — ports 1-100")
    print("  3. Full scan    — ports 1-1024")
    print("  4. Custom range")
    choice = input("\nChoice (1-4): ").strip()

    if choice == "1":
        ports = PORT_PRESETS["quick"]
    elif choice == "2":
        ports = PORT_PRESETS["top100"]
    elif choice == "3":
        ports = PORT_PRESETS["full"]
    elif choice == "4":
        start = int(input("  Start port: ") or 1)
        end = int(input("  End port: ") or 1024)
        ports = list(range(start, end + 1))
    else:
        ports = PORT_PRESETS["quick"]

    print(f"\nScanning {len(ports)} ports on {host}...")
    print("Please wait...\n")

    start_time = datetime.datetime.now()
    open_ports = scan_host(host, ports)
    duration = (datetime.datetime.now() - start_time).total_seconds()

    print_report(host, ip, len(ports), open_ports, duration)


if __name__ == "__main__":
    main()
