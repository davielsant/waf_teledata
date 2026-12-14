#!/usr/bin/env bash
# NGINX + ModSecurity v3 + CRS benchmark with the same harness as poc/coraza-caddy/bench-remote.sh
# (same k6 script, bodies, load generator and CSV columns). Run from the load generator. Lab only.
#
# Equivalent policy to the Caddy candidate (Caddyfile.rx): CRS 4.25.2 PL1, anomaly threshold 5,
# request body access on, response body inspection off, audit log off, JSON depth 1024,
# 1,000 arguments, 1 MB body limit. Baseline = the same NGINX with MODSEC_RULE_ENGINE=off.
# Required: WAF_ADDR, WAF_SSH. Optional: VUS_LIST, DURATION, MODES, BODIES, IMG.
set -euo pipefail
cd "$(dirname "$0")/../coraza-caddy"
WAF_ADDR=${WAF_ADDR:?WAF_ADDR required}; WAF_SSH=${WAF_SSH:?WAF_SSH required}
VUS_LIST=${VUS_LIST:-1 10}; DURATION=${DURATION:-30s}; MODES=${MODES:-get post}
BODIES=${BODIES:-10:0 300:0 10:16000}
IMG=${IMG:-owasp/modsecurity-crs:4.25-nginx-202612090212-lts}
K6_IMAGE=${K6_IMAGE:-grafana/k6:2.4.0}
[[ $DURATION =~ ^[0-9]+s$ ]] || { echo "DURATION must be like 30s" >&2; exit 2; }
OUT=out/modsec-$(date -u +%Y%m%d-%H%M%S); mkdir -p "$OUT"; CSV=$OUT/bench.csv
on_waf() { ssh -o BatchMode=yes "$WAF_SSH" "$1"; }
{ echo "date: $(date -u +%FT%TZ)"; echo "image: $IMG"; on_waf "docker image inspect $IMG --format '{{index .RepoDigests 0}}'; nproc; uname -r"; } > "$OUT/environment.txt"
echo "engine,host,mode,body_shape,body_bytes,vus,rps,avg_ms,p50_ms,p95_ms,p99_ms,max_ms,ok_rate,waf_cpu_pct,waf_mem" > "$CSV"
start() { # $1 = on | off
  on_waf "docker rm -f modsec-bench modsec-origin >/dev/null 2>&1; docker network rm modsec-bench >/dev/null 2>&1; \
    docker network create modsec-bench >/dev/null && \
    docker run -d --name modsec-origin --network modsec-bench ghcr.io/coreruleset/albedo:0.3.0 --port 8081 >/dev/null && \
    docker run -d --name modsec-bench --network modsec-bench -p $WAF_ADDR:8080:8080 \
      -e BACKEND=http://modsec-origin:8081 -e MODSEC_RULE_ENGINE=$1 -e PARANOIA=1 -e BLOCKING_PARANOIA=1 \
      -e ANOMALY_INBOUND=5 -e MODSEC_RESP_BODY_ACCESS=off -e MODSEC_AUDIT_ENGINE=off \
      -e MODSEC_REQ_BODY_JSON_DEPTH_LIMIT=1024 -e MODSEC_ARGUMENTS_LIMIT=1000 -e MODSEC_REQ_BODY_LIMIT=1048576 \
      $IMG >/dev/null"
  for _ in $(seq 60); do
    code=$(docker run --rm --network host curlimages/curl:8.11.1 -s -o /dev/null -w '%{http_code}' "http://$WAF_ADDR:8080/" || true)
    [ "$code" = 200 ] && return 0; sleep 1
  done
  echo "ModSecurity not ready" >&2; exit 1
}
for engine in off on; do
  start "$engine"
  for mode in $MODES; do
    shapes=$([ "$mode" = get ] && echo "0:0" || echo "$BODIES")
    for shape in $shapes; do
      items=${shape%%:*}; pad=${shape##*:}
      for vus in $VUS_LIST; do
        tag="modsec-$engine-$mode-$items-$pad-$vus"
        docker run --rm --network host --user "$(id -u):$(id -g)" -v "$PWD/k6:/scripts:ro" -v "$PWD/$OUT:/out" \
          -e TARGET="http://$WAF_ADDR:8080" -e HOST=localhost -e MODE="$mode" -e ITEMS="$items" -e PAD="$pad" -e VUS="$vus" -e DURATION="$DURATION" \
          "$K6_IMAGE" run -q --summary-export "/out/$tag.json" /scripts/baseline.js > /dev/null 2>&1 &
        k6pid=$!
        sleep "$(( ${DURATION%s} / 2 ))"
        stats=$(on_waf "docker stats --no-stream --format '{{.CPUPerc}},{{.MemUsage}}' modsec-bench" | sed 's/%//; s| / .*||')
        wait "$k6pid" || true
        python3 -c "
import json
m=json.load(open('$OUT/$tag.json'))['metrics']
d=m['http_req_duration']; r=m['http_reqs']; c=m['checks']
b=m.get('body_bytes',{}).get('avg',0)
print('$engine,modsec,$mode,$shape,%d,$vus,'%b+'%.0f,%.2f,%.2f,%.2f,%.2f,%.2f,%.4f,$stats'%(r['rate'],d['avg'],d['med'],d['p(95)'],d['p(99)'],d['max'],c['value']))" | tee -a "$CSV"
      done
    done
  done
done
on_waf "docker rm -f modsec-bench modsec-origin >/dev/null 2>&1; docker network rm modsec-bench >/dev/null 2>&1"
echo "Results: $OUT"
