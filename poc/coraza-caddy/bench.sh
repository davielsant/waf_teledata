#!/usr/bin/env bash
# Latency baseline: proxy-only vs detection vs blocking, at PL1 and PL4, benign traffic only.
# k6 runs inside the WAF container's network namespace, so it shares the same CPUs:
# results are RELATIVE overhead on this machine, never capacity figures.
set -euo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")"
OUT=out; mkdir -p "$OUT"
IMG=waf-poc-coraza-caddy
NAME=waf-poc-bench
K6_IMAGE=${K6_IMAGE:-grafana/k6:latest}
VUS=${VUS:-20}; DURATION=${DURATION:-30s}
CSV="$OUT/bench.csv"
PY=$(command -v python3 || command -v python)
echo "pl,host,rps,avg_ms,p50_ms,p95_ms,p99_ms,max_ms,ok_rate" > "$CSV"
docker run --rm "$K6_IMAGE" version | tee "$OUT/bench-k6-version.txt"

for pl in 1 4; do
  docker rm -f "$NAME" > /dev/null 2>&1 || true
  docker run -d --name "$NAME" -e PL="$pl" "$IMG" > /dev/null
  sleep 5
  for host in nowaf.test detect.test block.test; do
    docker run --rm --network "container:$NAME" -v "$PWD/k6:/scripts:ro" -v "$PWD/$OUT:/out" \
      -e HOST="$host" -e VUS="$VUS" -e DURATION="$DURATION" "$K6_IMAGE" run -q \
      --summary-export "/out/bench-PL$pl-$host.json" /scripts/baseline.js > /dev/null
    "$PY" -c "
import json,sys
m=json.load(open('$OUT/bench-PL$pl-$host.json'))['metrics']
d=m['http_req_duration']; r=m['http_reqs']; c=m['checks']
print('$pl,$host,%.0f,%.2f,%.2f,%.2f,%.2f,%.2f,%.4f'%(r['rate'],d['avg'],d['med'],d['p(95)'],d['p(99)'],d['max'],c['value']))" | tee -a "$CSV"
  done
done
docker rm -f "$NAME" > /dev/null
docker info --format 'host: {{.OperatingSystem}} kernel={{.KernelVersion}} cpus={{.NCPU}} mem={{.MemTotal}}' >> "$OUT/bench-k6-version.txt"
