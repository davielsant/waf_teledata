#!/usr/bin/env bash
# Phase 8 DAST with OWASP ZAP (lab, run on the WAF host). Reports go to $OUT (default ~/p8zap).
#   - dashboard: active scan (zap-full-scan) of the management UI/API on MGMT_IP:8443, unauthenticated
#     surface (login, static UI, every /api route answering without a session);
#   - WAF front: passive scan (zap-baseline) of a protected site through the edge network, as a client
#     would see it (responses produced by the WAF: challenge page, refusals, headers).
#   bash tests/phase8/zap-scan.sh
set -euo pipefail
ZAP=ghcr.io/zaproxy/zaproxy@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c # 2.17.1
OUT=${OUT:-$HOME/p8zap}
P=${COMPOSE_PROJECT_NAME:-wafteledata}
mkdir -p "$OUT" && chmod 777 "$OUT"
docker run --rm --network host -v "$OUT:/zap/wrk:rw" "$ZAP" \
  zap-full-scan.py -t http://127.0.0.1:8443/ -m 3 -T 30 -I -r dashboard.html -J dashboard.json -w dashboard.md || true
docker run --rm --network "${P}_edge" --add-host shop.lab.test:10.231.250.10 -v "$OUT:/zap/wrk:rw" "$ZAP" \
  zap-baseline.py -t https://shop.lab.test/ -m 2 -I -r waf-front.html -J waf-front.json -w waf-front.md || true
python3 - "$OUT" <<'PY'
import json, sys, collections
out = sys.argv[1]
risk = {"3": "High", "2": "Medium", "1": "Low", "0": "Informational"}
for name in ("dashboard", "waf-front"):
    d = json.load(open(f"{out}/{name}.json"))
    c = collections.Counter()
    for site in d.get("site", []):
        for a in site.get("alerts", []):
            c[risk[a["riskcode"]]] += 1
            print(f"{name}: {risk[a['riskcode']]:13} {a['alert']} ({a['count']} instances)")
    print(f"{name}: SUMMARY " + " ".join(f"{k}={c[k]}" for k in ("High", "Medium", "Low", "Informational")))
PY
