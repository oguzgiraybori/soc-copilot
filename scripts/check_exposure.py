"""Check from OUTSIDE the VPS which TCP ports answer (acceptance criterion, §14).

Run on the laptop:   python scripts/check_exposure.py <vps-ip>
Expected result: only 22 (SSH) is open. Caldera (8888), the dashboard (8000) and
Wazuh (1514/1515/55000) must NOT answer; they are reachable only through the SSH
tunnel (R11.2, R11.3). This only connects to our own server.
"""

from __future__ import annotations

import socket
import sys
from concurrent.futures import ThreadPoolExecutor

# Lab services + common ports + the Google Ops Agent ports seen listening on 0.0.0.0.
PORTS = {
    21: "ftp", 22: "ssh", 80: "http", 443: "https", 1514: "wazuh-agent", 1515: "wazuh-enroll",
    2222: "caldera-ftp", 3306: "mysql", 3389: "rdp", 5601: "kibana", 7010: "caldera-tcp",
    7012: "caldera-ws", 8000: "copilot-dashboard", 8022: "caldera-ssh", 8443: "caldera-https",
    8853: "caldera-dns", 8888: "caldera", 9200: "indexer", 20201: "ops-agent", 20202: "ops-agent",
    55000: "wazuh-api",
}


def probe(host: str, port: int, timeout: float = 3.0) -> str:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return "OPEN"
    except ConnectionRefusedError:
        return "closed"
    except OSError:
        return "filtered"


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    host = sys.argv[1]
    with ThreadPoolExecutor(max_workers=16) as pool:
        results = dict(zip(PORTS, pool.map(lambda p: probe(host, p), PORTS)))
    for port, state in results.items():
        print(f"{port:>6}  {PORTS[port]:<18} {state}")
    unexpected = [p for p, s in results.items() if s == "OPEN" and p != 22]
    if unexpected:
        print(f"FAIL: unexpected open ports: {unexpected}")
        return 1
    if results[22] != "OPEN":
        print("WARN: SSH did not answer")
    print("PASS: only SSH answers from outside")
    return 0


if __name__ == "__main__":
    sys.exit(main())
