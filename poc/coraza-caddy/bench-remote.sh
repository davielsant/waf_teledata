#!/usr/bin/env bash
# Reference-hardware latency/capacity benchmark. Runs on the LOAD GENERATOR, never on the WAF host.
# It restarts the PoC container on the WAF host over SSH for each paranoia level, then drives
# benign traffic from this machine across the lab network with k6.
# Guide: docs/operations/reference-benchmark-host.md
#
# Required:  WAF_ADDR  LAN IP of the WAF host (the container publishes 8080 on this IP only)
# Optional:  WAF_SSH   user@host for the WAF host. Empty = run docker locally (script self-test only)
#            VUS_LIST  concurrency steps (default "10 50 100 200")
#            DURATION  per step, whole seconds (default 60s)   MODES (default "get post")   PLS (default "1 4")
#            BODIES    post-mode JSON shapes as items:pad (default "10:0 300:0 10:16000")
#                      10:0 = 0.5 KB/34 fields, 300:0 = ~12.5 KB/904 fields, 10:16000 = ~16.5 KB/34 fields.
#                      More than 333 items exceeds SecArgumentsLimit 1000 and is rejected (rules 200004/200005).
set -euo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")"

: "${WAF_ADDR:?set WAF_ADDR to the WAF host LAN IP}"
WAF_SSH=${WAF_SSH:-}
VUS_LIST=${VUS_LIST:-10 50 100 200}
DURATION=${DURATION:-60s}
MODES=${MODES:-get post}
PLS=${PLS:-1 4}
BODIES=${BODIES:-10:0 300:0 10:16000}
IMG=${IMG:-waf-poc-coraza-caddy}
NAME=waf-poc-bench
K6_IMAGE=${K6_IMAGE:-grafana/k6:2.4.0}
[[ $DURATION =~ ^[0-9]+s$ ]] || { echo "DURATION must be whole seconds, e.g. 60s"; exit 1; }
PY=$(command -v python3 || command -v python)
OUT=out/remote-$(date +%Y%m%d-%H%M%S); mkdir -p "$OUT"
CSV="$OUT/bench.csv"

on_waf() { if [ -n "$WAF_SSH" ]; then ssh -o BatchMode=yes "$WAF_SSH" "$1"; else bash -c "$1"; fi; }

# --- Environment record (both machines) ---
{
  echo "date: $(date -u +%FT%TZ)"
  echo "== WAF host =="
  on_waf 'uname -srm; . /etc/os-release && echo "$PRETTY_NAME"; lscpu | grep -E "^(Model name|CPU\(s\)|Thread|Core|Socket|CPU max MHz)"; free -h | head -2; cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor 2>/dev/null || echo "governor: n/a"; docker version --format "docker {{.Server.Version}}"'
  on_waf "docker image inspect --format 'image {{.Id}}' $IMG"
  echo "== Load generator =="
  uname -srm; lscpu 2>/dev/null | grep -E "^(Model name|CPU\(s\))" || true
  docker run --rm "$K6_IMAGE" version
} > "$OUT/environment.txt" 2>&1
cat "$OUT/environment.txt"

echo "pl,host,mode,body_shape,body_bytes,vus,rps,avg_ms,p50_ms,p95_ms,p99_ms,max_ms,ok_rate,waf_cpu_pct,waf_mem" > "$CSV"

for pl in $PLS; do
  on_waf "docker rm -f $NAME >/dev/null 2>&1 || true; docker run -d --name $NAME -e PL=$pl -e WAF_RX_ENGINE=${WAF_RX_ENGINE:-go} -p $WAF_ADDR:8080:8080 $IMG >/dev/null"
  # Wait for Caddy (421 = unknown-Host default site answered)
  for _ in $(seq 1 30); do
    code=$(docker run --rm --network host curlimages/curl:8.11.1 -s -o /dev/null -w '%{http_code}' "http://$WAF_ADDR:8080/" || true)
    [ "$code" = 421 ] && break; sleep 1
  done
  [ "$code" = 421 ] || { echo "WAF not reachable at $WAF_ADDR:8080 (got $code)"; exit 1; }

  for mode in $MODES; do
    shapes=$BODIES; [ "$mode" = get ] && shapes=0:0
    for shape in $shapes; do
    items=${shape%%:*}; pad=${shape##*:}
    for host in nowaf.test detect.test block.test; do
      for vus in $VUS_LIST; do
        tag="PL$pl-$host-$mode-$items-$pad-$vus"
        # Run k6 as the invoking user: the image's default uid (12345) cannot write to $OUT on a Linux bind mount
        docker run --rm --network host --user "$(id -u):$(id -g)" -v "$PWD/k6:/scripts:ro" -v "$PWD/$OUT:/out" \
          -e TARGET="http://$WAF_ADDR:8080" -e HOST="$host" -e MODE="$mode" -e ITEMS="$items" -e PAD="$pad" -e VUS="$vus" -e DURATION="$DURATION" \
          "$K6_IMAGE" run -q --summary-export "/out/$tag.json" /scripts/baseline.js > /dev/null 2>&1 &
        k6pid=$!
        # Sample WAF container CPU/memory once the run has reached steady state
        sleep "$(( ${DURATION%s} / 2 ))"
        stats=$(on_waf "docker stats --no-stream --format '{{.CPUPerc}},{{.MemUsage}}' $NAME" | sed 's/%//; s| / .*||')
        wait "$k6pid" || true   # k6 exits non-zero only on threshold failures; none are defined
        "$PY" -c "
import json
m=json.load(open('$OUT/$tag.json'))['metrics']
d=m['http_req_duration']; r=m['http_reqs']; c=m['checks']
b=m.get('body_bytes',{}).get('avg',0)
print('$pl,$host,$mode,$shape,%d,$vus,'%b+'%.0f,%.2f,%.2f,%.2f,%.2f,%.2f,%.4f,$stats'%(r['rate'],d['avg'],d['med'],d['p(95)'],d['p(99)'],d['max'],c['value']))" | tee -a "$CSV"
      done
    done
    done
  done
done
on_waf "docker rm -f $NAME >/dev/null"
echo "Results: $OUT"
