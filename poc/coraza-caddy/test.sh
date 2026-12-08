#!/usr/bin/env bash
# Phase 0 PoC runner: build, functional matrix at PL1..PL4, TLS protocol parity (h1/h2/h3),
# reload soak with memory trend. Lab use only: the container binds to 127.0.0.1.
set -euo pipefail
export MSYS_NO_PATHCONV=1   # Git Bash on Windows would rewrite container paths like /caddy
cd "$(dirname "$0")"
OUT=out; mkdir -p "$OUT"
IMG=waf-poc-coraza-caddy
NAME=waf-poc
PORT=${PORT:-18080}
RELOADS=${RELOADS:-1000}
H3CLIENT=waf-poc-h3client

latest() { curl -fsSL "https://api.github.com/repos/$1/releases/latest" | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -1; }
CADDY_VERSION=${CADDY_VERSION:-$(latest caddyserver/caddy)}
CORAZA_CADDY_VERSION=${CORAZA_CADDY_VERSION:-$(latest corazawaf/coraza-caddy)}
XCADDY_VERSION=${XCADDY_VERSION:-$(latest caddyserver/xcaddy)}
echo "Building caddy=$CADDY_VERSION coraza-caddy=$CORAZA_CADDY_VERSION xcaddy=$XCADDY_VERSION"

docker build -q -t "$IMG" \
  --build-arg CADDY_VERSION="$CADDY_VERSION" \
  --build-arg CORAZA_CADDY_VERSION="$CORAZA_CADDY_VERSION" \
  --build-arg XCADDY_VERSION="$XCADDY_VERSION" . > /dev/null
docker build -q -t "$H3CLIENT" h3client > /dev/null
docker create --name "$NAME-v" "$IMG" > /dev/null && docker cp "$NAME-v:/versions.txt" "$OUT/versions.txt" > /dev/null && docker rm "$NAME-v" > /dev/null

PASS=0; FAIL=0
REPORT="$OUT/report.txt"; : > "$REPORT"
log() { echo "$*" | tee -a "$REPORT"; }
result() { # desc got expected
  if [[ "$2" == "$3" ]]; then PASS=$((PASS+1)); log "  PASS $1 -> $2"
  else FAIL=$((FAIL+1)); log "  FAIL $1 -> got $2 expected $3"; fi
}

# HTTP/1.1 cleartext from the host
check() { # host expected desc curl-args...
  local host=$1 exp=$2 desc=$3; shift 3
  local got
  got=$(curl -s -o "$OUT/.body" -w '%{http_code}' -H "Host: $host" "$@" "http://127.0.0.1:$PORT/") || got="curl-error:$got"
  result "$host $desc" "$got" "$exp"
}

# TLS via h3client (h3client/) in the WAF's network namespace; also asserts the negotiated protocol
check_tls() { # proto(1.1|2|3) host expected desc h3client-args...
  local proto=$1 host=$2 exp=$3 desc=$4; shift 4
  local got
  got=$(docker run --rm --network "container:$NAME" "$H3CLIENT" -proto "$proto" -host "$host" "$@") || true
  result "$host tls-h$proto $desc" "$got" "$exp/h$proto"
}

attacks_tls() { # proto host expected
  local p=$1 h=$2 e=$3
  check_tls "$p" "$h" "$e" "sqli-query" -q "id=1' OR '1'='1"
  check_tls "$p" "$h" "$e" "xss-query"  -q "q=<script>alert(1)</script>"
  check_tls "$p" "$h" "$e" "lfi-query"  -q "file=../../../../etc/passwd"
  check_tls "$p" "$h" "$e" "rce-query"  -q "cmd=;cat /etc/passwd"
  check_tls "$p" "$h" "$e" "scanner-ua" -ua "Nikto/2.1.6"
  check_tls "$p" "$h" "$e" "sqli-json"  -json "{\"user\":\"admin' UNION SELECT password FROM users--\"}"
  check_tls "$p" "$h" "$e" "xss-form"   -form "comment=<img src=x onerror=alert(1)>"
  check_tls "$p" "$h" "$e" "rce-xml-attr" -xml '<?xml version="1.0"?><root><a probe="; cat /etc/passwd"></a></root>'
}

attack_args() { # emits one attack per line: name<TAB>curl args (eval'd)
  cat <<'EOF'
sqli-query	-G --data-urlencode "id=1' OR '1'='1"
xss-query	-G --data-urlencode "q=<script>alert(1)</script>"
lfi-query	-G --data-urlencode "file=../../../../etc/passwd"
rce-query	-G --data-urlencode "cmd=;cat /etc/passwd"
scanner-ua	-A "Nikto/2.1.6"
sqli-json	-X POST -H "Content-Type: application/json" --data '{"user":"admin\u0027 UNION SELECT password FROM users--"}'
xss-form	-X POST --data-urlencode "comment=<img src=x onerror=alert(1)>"
rce-xml-attr	-X POST -H "Content-Type: application/xml" --data '<?xml version="1.0"?><root><a probe="; cat /etc/passwd"></a></root>'
EOF
}

attacks() { # host expected
  local h=$1 e=$2
  while IFS=$'\t' read -r name args; do
    eval "set -- $args"
    check "$h" "$e" "$name" "$@"
  done < <(attack_args)
}

start() { # pl
  docker rm -f "$NAME" > /dev/null 2>&1 || true
  docker run -d --name "$NAME" -e PL="$1" -p "127.0.0.1:$PORT:8080" "$IMG" > /dev/null
  for _ in $(seq 1 60); do curl -s -o "$OUT/.body" "http://127.0.0.1:$PORT/" && return 0; sleep 1; done
  log "PL$1: container failed to start"; docker logs "$NAME" 2>&1 | tail -20 | tee -a "$REPORT"; FAIL=$((FAIL+1)); return 1
}

run_pl() {
  local pl=$1
  start "$pl" || return
  log "== PL$pl =="
  check block.test  200 "benign-get"
  check block.test  200 "benign-search" -G --data-urlencode "q=red shoes size 42"
  check detect.test 200 "benign-get"
  check unknown.test 421 "unknown-host"
  attacks block.test 403
  attacks detect.test 200
  if [[ $pl == 1 ]]; then
    log "  -- TLS protocol parity (PL1) --"
    for p in 1.1 2 3; do
      check_tls "$p" block.test 200 "benign-get"
      attacks_tls "$p" block.test 403
      check_tls "$p" detect.test 200 "sqli-detect-only" -q "id=1' OR '1'='1"
    done
  fi
  docker logs "$NAME" > "$OUT/caddy-PL$pl.log" 2>&1
  log "  distinct rule IDs matched: $(grep -oE '\[id \\"[0-9]+' "$OUT/caddy-PL$pl.log" | sort -u | tr -dc '0-9\n' | paste -sd, -)"
  # Coraza's rule-match lines carry no hostname; a transaction with warnings but no "Access denied" came from detect.test.
  local uid='unique_id \\"[A-Za-z0-9]+'
  log "  transactions logged but not denied (detection-only): $(comm -23 \
    <(grep 'Coraza: Warning' "$OUT/caddy-PL$pl.log" | grep -oE "$uid" | sort -u) \
    <(grep 'Access denied' "$OUT/caddy-PL$pl.log" | grep -oE "$uid" | sort -u) | wc -l)"
}

for pl in 1 2 3 4; do run_pl "$pl"; done

# Reload soak at PL1: forced reloads rebuild both WAF instances + full CRS. Memory sampled every 100.
start 1
mem() { docker stats --no-stream --format '{{.MemUsage}}' "$NAME" | cut -d/ -f1 | tr -d ' '; }
log "== reload soak: $RELOADS forced reloads =="
log "  mem@0=$(mem)"
T0=$SECONDS
for i in $(seq 1 "$RELOADS"); do
  docker exec "$NAME" /caddy reload --config /etc/caddy/Caddyfile --adapter caddyfile --force > /dev/null 2>&1 || { log "  reload $i FAILED"; FAIL=$((FAIL+1)); break; }
  (( i % 100 == 0 )) && log "  mem@$i=$(mem) t=$((SECONDS-T0))s"
done
sleep 60
log "  mem@idle+60s=$(mem)"
check block.test 403 "post-soak sqli" -G --data-urlencode "id=1' OR '1'='1"
docker rm -f "$NAME" > /dev/null

log ""; log "TOTAL: PASS=$PASS FAIL=$FAIL"
[[ $FAIL -eq 0 ]]
