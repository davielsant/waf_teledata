#!/usr/bin/env python3
"""Measures the service gap of one proxy restart (L-047), standard library only. Run on the WAF host.

    python3 restart_gap.py --addr 172.30.200.182 --host a.lab.test --restart "docker restart wafteledata-waf-proxy-1"

Clients open a new TLS connection for every request (SNI = --host) at a fixed pace: a legitimate GET
(expect 2xx-4xx except 403/5xx) and, every 5th request, a SQL injection (expect 403). After a short
warm-up the restart command runs. Reported: every unexpected result, the gap from the first to the
last unexpected result, and whether any attack was answered without a 403 by a serving proxy (an
uninspected pass). Refused connections and 503 count as "no service", never as a pass.
"""
import argparse, json, socket, ssl, subprocess, threading, time

ATTACK = "/?id=1%27%20OR%20%271%27%3D%271"


def one(addr, port, host, path, timeout):
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
    try:
        with socket.create_connection((addr, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as s:
                s.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: restart-gap\r\nConnection: close\r\n\r\n".encode())
                line = s.recv(64).split(b"\r\n", 1)[0].decode(errors="replace")
                return int(line.split()[1]) if line.startswith("HTTP/") else -2
    except (ConnectionRefusedError, ConnectionResetError):
        return -1
    except (OSError, ssl.SSLError, ValueError, IndexError):
        return -2


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--addr", required=True)
    ap.add_argument("--port", type=int, default=443)
    ap.add_argument("--host", required=True)
    ap.add_argument("--path", default="/")
    ap.add_argument("--restart", required=True, help="shell command that restarts the proxy")
    ap.add_argument("--threads", type=int, default=4)
    ap.add_argument("--interval", type=float, default=0.05, help="seconds between requests per thread")
    ap.add_argument("--warmup", type=float, default=3)
    ap.add_argument("--after", type=float, default=25, help="seconds to keep measuring after the restart command returns")
    ap.add_argument("--json", default="")
    a = ap.parse_args()

    results, lock, stop = [], threading.Lock(), threading.Event()

    def worker(k):
        n = 0
        while not stop.is_set():
            attack = n % 5 == 4
            t0 = time.time()
            code = one(a.addr, a.port, a.host, ATTACK if attack else a.path, 2)
            ok = code == 403 if attack else (200 <= code < 500 and code != 403)
            with lock:
                results.append((t0, attack, code, ok))
            n += 1
            time.sleep(max(0, a.interval - (time.time() - t0)))

    ts = [threading.Thread(target=worker, args=(k,), daemon=True) for k in range(a.threads)]
    for t in ts:
        t.start()
    time.sleep(a.warmup)
    r0 = time.time()
    rc = subprocess.run(a.restart, shell=True, capture_output=True, text=True)
    r1 = time.time()
    time.sleep(a.after)
    stop.set()
    for t in ts:
        t.join(5)

    bad = [r for r in results if not r[3]]
    pre = [r for r in results if r[0] < r0]
    passes = [r for r in results if r[1] and r[2] not in (403, -1, -2, 503)]
    out = {
        "restart_command_s": round(r1 - r0, 3), "restart_rc": rc.returncode,
        "requests": len(results), "before_restart_unexpected": sum(1 for r in pre if not r[3]),
        "unexpected": len(bad),
        "codes_unexpected": {str(c): sum(1 for r in bad if r[2] == c) for c in sorted({r[2] for r in bad})},
        "gap_s": round(bad[-1][0] - bad[0][0], 3) if bad else 0.0,
        "first_unexpected_after_restart_s": round(bad[0][0] - r0, 3) if bad else None,
        "last_unexpected_after_restart_s": round(bad[-1][0] - r0, 3) if bad else None,
        "attacks": sum(1 for r in results if r[1]), "attack_passes": len(passes),
    }
    print(json.dumps(out, indent=2))
    if a.json:
        with open(a.json, "w") as f:
            json.dump(out, f, indent=2)


if __name__ == "__main__":
    main()
