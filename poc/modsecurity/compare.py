"""Compare bench.csv files from bench-remote.sh (Caddy+Coraza) and bench-modsec.sh (NGINX+ModSecurity).

Overhead is always measured against the same stack's own proxy-only baseline:
Caddy: block.test vs nowaf.test; ModSecurity: engine on vs engine off.
Usage: python3 compare.py label=path/bench.csv [label=path/bench.csv ...]
"""
import csv
import sys

SHAPES = [("get", "0:0", "GET"), ("post", "10:0", "JSON 0.5 KB / 34 fields"),
          ("post", "300:0", "JSON 12.6 KB / 904 fields"), ("post", "10:16000", "JSON 16.5 KB / 1 long field")]


def load(path):
    rows = list(csv.DictReader(open(path)))
    out = {}
    for r in rows:
        if "engine" in r:  # ModSecurity CSV
            role = "waf" if r["engine"] == "on" else "base"
        else:
            role = {"block.test": "waf", "nowaf.test": "base"}.get(r["host"])
            if role is None or r.get("pl", "1") != "1":
                continue
        out[(role, r["mode"], r["body_shape"], r["vus"])] = r
    return out


def main():
    data = {}
    for arg in sys.argv[1:]:
        label, path = arg.split("=", 1)
        data[label] = load(path)
    print("| Request | " + " | ".join(f"{l} p50 / p95 overhead (1 VU)" for l in data) + " | "
          + " | ".join(f"{l} req/s (10 VU)" for l in data) + " |")
    print("|---" * (1 + 2 * len(data)) + "|")
    for mode, shape, name in SHAPES:
        cells, rps = [], []
        for label, d in data.items():
            w, b = d.get(("waf", mode, shape, "1")), d.get(("base", mode, shape, "1"))
            if w and b:
                cells.append("+%.1f / +%.1f ms" % (float(w["p50_ms"]) - float(b["p50_ms"]),
                                                   float(w["p95_ms"]) - float(b["p95_ms"])))
            else:
                cells.append("n/a")
            w10 = d.get(("waf", mode, shape, "10"))
            ok = w10 and float(w10["ok_rate"]) >= 0.999
            rps.append(("%s" % w10["rps"]) + ("" if ok else " (ok_rate %s)" % w10["ok_rate"]) if w10 else "n/a")
        print(f"| {name} | " + " | ".join(cells) + " | " + " | ".join(rps) + " |")


if __name__ == "__main__":
    main()
