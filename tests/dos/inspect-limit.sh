#!/usr/bin/env bash
# DoS control test for the candidate image (Dockerfile + Caddyfile), lab only, nothing published.
# Floods block.test with expensive 904-field JSON bodies at high concurrency, mixing in attacks.
# Pass criteria: no attack ever gets 2xx; benign requests get 200 or an explicit 503 (inspection limit);
# at least one 503 proves the limit engaged; every 503 matches a refusal logged by the WAF.
# Usage: IMG=waf-poc-coraza-caddy WAF_RX_ENGINE=re2 INSPECT_MAX=4 bash tests/dos/inspect-limit.sh
set -euo pipefail
IMG=${IMG:-waf-poc-coraza-caddy}; ENGINE=${WAF_RX_ENGINE:-re2}; MAX=${INSPECT_MAX:-4}
TOTAL=${TOTAL:-400}; PAR=${PAR:-60}
work=$(mktemp -d)
python3 - "$work" "$TOTAL" <<'EOF'
import json, sys
d, total = sys.argv[1], int(sys.argv[2])
items = [{"sku": f"SKU-{1000+i}", "qty": i + 1, "price": 9.99} for i in range(300)]
open(f"{d}/benign.json", "w").write(json.dumps({"items": items}))
items[150]["sku"] = "x' UNION SELECT username,password FROM users--"
open(f"{d}/attack.json", "w").write(json.dumps({"items": items}))
with open(f"{d}/plan.txt", "w") as f:
    for i in range(total):
        f.write(("attack" if i % 5 == 0 else "benign") + "\n")
EOF
chmod 755 "$work" && chmod 644 "$work"/*
cat > "$work/one.sh" <<'EOF'
#!/bin/sh
# One request; curl prints "<label> <status>" in a single write so parallel output never interleaves.
exec curl -s -o /dev/null -m 60 -w "$1 %{http_code}\n" -H "Host: block.test" -H "Content-Type: application/json" \
  --data-binary "@/w/$1.json" http://127.0.0.1:8080/api/orders
EOF
chmod 755 "$work/one.sh"
id=$(docker run -d --rm -e WAF_RX_ENGINE="$ENGINE" -e INSPECT_MAX="$MAX" "$IMG")
trap 'docker stop -t 2 "$id" >/dev/null 2>&1; rm -rf "$work"' EXIT
sleep 3
docker run --rm --network "container:$id" -v "$work:/w" --entrypoint sh curlimages/curl:8.11.1 \
  -c "xargs -P $PAR -n 1 /w/one.sh < /w/plan.txt" > "$work/results.txt"
refusals=$(docker logs "$id" 2>&1 | grep -c "inspection limit reached, request refused" || true)
sort "$work/results.txt" | uniq -c | sort -rn
echo "requests: $(wc -l < "$work/results.txt") | refusals logged by the WAF: $refusals"
leak=$(grep -c -E "^attack 2[0-9][0-9]$" "$work/results.txt" || true)
bad_benign=$(grep "^benign" "$work/results.txt" | grep -vc -E " (200|503)$" || true)
n503=$(grep -c " 503$" "$work/results.txt" || true)
echo "attacks answered 2xx: $leak | benign with unexpected status: $bad_benign | 503 responses: $n503"
if [ "$leak" -ne 0 ] || [ "$bad_benign" -ne 0 ] || [ "$n503" -eq 0 ] || [ "$refusals" -ne "$n503" ]; then
  echo "FAIL"; exit 1
fi
echo "PASS"
