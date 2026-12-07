#!/usr/bin/env bash
# Phase 0 PoC runner: build, start, run the functional matrix at PL1..PL4, run a reload loop, record results.
# Lab use only: the container binds to 127.0.0.1.
set -euo pipefail
export MSYS_NO_PATHCONV=1   # Git Bash on Windows would rewrite container paths like /caddy
cd "$(dirname "$0")"
OUT=out; mkdir -p "$OUT"
IMG=waf-poc-coraza-caddy
NAME=waf-poc
PORT=${PORT:-18080}

latest() { curl -fsSL "https://api.github.com/repos/$1/releases/latest" | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -1; }
CADDY_VERSION=${CADDY_VERSION:-$(latest caddyserver/caddy)}
CORAZA_CADDY_VERSION=${CORAZA_CADDY_VERSION:-$(latest corazawaf/coraza-caddy)}
XCADDY_VERSION=${XCADDY_VERSION:-$(latest caddyserver/xcaddy)}
echo "Building caddy=$CADDY_VERSION coraza-caddy=$CORAZA_CADDY_VERSION xcaddy=$XCADDY_VERSION"

docker build -q -t "$IMG" \
  --build-arg CADDY_VERSION="$CADDY_VERSION" \
  --build-arg CORAZA_CADDY_VERSION="$CORAZA_CADDY_VERSION" \
  --build-arg XCADDY_VERSION="$XCADDY_VERSION" . > /dev/null
docker run --rm --entrypoint /caddy "$IMG" version > /dev/null
docker create --name "$NAME-v" "$IMG" > /dev/null && docker cp "$NAME-v:/versions.txt" "$OUT/versions.txt" > /dev/null && docker rm "$NAME-v" > /dev/null

PASS=0; FAIL=0
REPORT="$OUT/report.txt"; : > "$REPORT"
log() { echo "$*" | tee -a "$REPORT"; }

check() { # host expected desc curl-args...
  local host=$1 exp=$2 desc=$3; shift 3
  local got
  got=$(curl -s -o "$OUT/.body" -w '%{http_code}' -H "Host: $host" "$@" "http://127.0.0.1:$PORT/") || got="curl-error:$got"
  if [[ "$got" == "$exp" ]]; then PASS=$((PASS+1)); log "  PASS $host $desc -> $got"
  else FAIL=$((FAIL+1)); log "  FAIL $host $desc -> got $got expected $exp"; fi
}

attacks() { # host expected
  local h=$1 e=$2
  check "$h" "$e" "sqli-query"    -G --data-urlencode "id=1' OR '1'='1"
  check "$h" "$e" "xss-query"     -G --data-urlencode "q=<script>alert(1)</script>"
  check "$h" "$e" "lfi-query"     -G --data-urlencode "file=../../../../etc/passwd"
  check "$h" "$e" "rce-query"     -G --data-urlencode "cmd=;cat /etc/passwd"
  check "$h" "$e" "scanner-ua"    -A "Nikto/2.1.6"
  check "$h" "$e" "sqli-json"     -X POST -H "Content-Type: application/json" --data '{"user":"admin\u0027 UNION SELECT password FROM users--"}'
  check "$h" "$e" "xss-form"      -X POST --data-urlencode "comment=<img src=x onerror=alert(1)>"
}

run_pl() {
  local pl=$1
  docker rm -f "$NAME" > /dev/null 2>&1 || true
  docker run -d --name "$NAME" -e PL="$pl" -p "127.0.0.1:$PORT:8080" "$IMG" > /dev/null
  for _ in $(seq 1 60); do curl -s -o "$OUT/.body" "http://127.0.0.1:$PORT/" && break; sleep 1; done
  if ! docker ps --filter "name=^$NAME$" --format '{{.Names}}' | grep -q "$NAME"; then
    log "PL$pl: container failed to start"; docker logs "$NAME" 2>&1 | tail -20 | tee -a "$REPORT"; FAIL=$((FAIL+1)); return
  fi
  log "== PL$pl =="
  check block.test  200 "benign-get"
  check block.test  200 "benign-search" -G --data-urlencode "q=red shoes size 42"
  check detect.test 200 "benign-get"
  check unknown.test 421 "unknown-host"
  attacks block.test 403
  attacks detect.test 200
  docker logs "$NAME" > "$OUT/caddy-PL$pl.log" 2>&1
  log "  distinct rule IDs matched: $(grep -oE '\[id \\"[0-9]+' "$OUT/caddy-PL$pl.log" | sort -u | tr -dc '0-9\n' | paste -sd, -)"
  # Coraza's rule-match lines carry no hostname; a transaction with warnings but no "Access denied" came from detect.test.
  local uid='unique_id \\"[A-Za-z0-9]+'
  log "  transactions logged but not denied (detection-only): $(comm -23 \
    <(grep 'Coraza: Warning' "$OUT/caddy-PL$pl.log" | grep -oE "$uid" | sort -u) \
    <(grep 'Access denied' "$OUT/caddy-PL$pl.log" | grep -oE "$uid" | sort -u) | wc -l)"
}

for pl in 1 2 3 4; do run_pl "$pl"; done

# Reload loop at PL1 (forced reload rebuilds WAF instances)
run_pl 1 > /dev/null
RSS0=$(docker stats --no-stream --format '{{.MemUsage}}' "$NAME")
T0=$SECONDS
for _ in $(seq 1 ${RELOADS:-100}); do
  docker exec "$NAME" /caddy reload --config /etc/caddy/Caddyfile --adapter caddyfile --force > /dev/null 2>&1 || { log "reload FAILED"; FAIL=$((FAIL+1)); break; }
done
RSS1=$(docker stats --no-stream --format '{{.MemUsage}}' "$NAME")
log "== reload loop: ${RELOADS:-100} forced reloads in $((SECONDS-T0))s; mem before=$RSS0 after=$RSS1 =="
check block.test 403 "post-reload sqli" -G --data-urlencode "id=1' OR '1'='1"
docker rm -f "$NAME" > /dev/null

log ""; log "TOTAL: PASS=$PASS FAIL=$FAIL"
[[ $FAIL -eq 0 ]]
