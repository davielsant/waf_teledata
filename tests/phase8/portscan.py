#!/usr/bin/env python3
"""Phase 8 exposure check: TCP connect scan of every port of the WAF host from another machine
(standard library only). Expected: only the ports the deployment publishes on PUBLIC_IP (80, 443)
plus the host's own SSH; never PostgreSQL, the dashboard (MGMT_IP is loopback) or the Caddy admin API.

    python3 portscan.py <host> [expected ports, comma separated]
"""
import socket, sys
from concurrent.futures import ThreadPoolExecutor

host = sys.argv[1]
expected = {int(p) for p in (sys.argv[2] if len(sys.argv) > 2 else "22,80,443").split(",")}


def probe(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(0.5)
    try:
        return port if s.connect_ex((host, port)) == 0 else None
    finally:
        s.close()


with ThreadPoolExecutor(max_workers=400) as ex:
    open_ports = sorted(p for p in ex.map(probe, range(1, 65536)) if p)
print(f"host {host}: {len(open_ports)} open TCP ports of 65535: {open_ports}")
extra = [p for p in open_ports if p not in expected]
print("unexpected open ports:", extra or "none")
sys.exit(1 if extra else 0)
