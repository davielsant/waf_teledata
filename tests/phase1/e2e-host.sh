#!/usr/bin/env bash
# shellcheck disable=SC2053  # "want" values are intentional glob patterns.
# Phase 1 acceptance, WAF host side (run in deploy/ of a lab installation with a bundle applied).
#   bash ../tests/phase1/e2e-host.sh
# Health checks, origin isolation inside Docker, rollback on a failing bundle, tampered and downgraded
# bundles refused, re-apply after a proxy restart, and a backup/restore drill.
set -uo pipefail
shopt -s extglob
export COMPOSE_PROJECT_NAME=${COMPOSE_PROJECT_NAME:-wafteledata} COMPOSE_BAKE=false
dc() { docker compose -f compose.yaml -f lab/compose.lab.yaml "$@"; }
pass=0; fail=0
ok()  { echo "PASS $*"; pass=$((pass+1)); }
bad() { echo "FAIL $*"; fail=$((fail+1)); }
check() { local desc=$1 got=$2 want=$3; if [[ "$got" == $want ]]; then ok "$desc -> $got"; else bad "$desc -> got '$got' want '$want'"; fi; }
status() { docker exec "${COMPOSE_PROJECT_NAME}-waf-agent-1" /usr/local/bin/waf-agent status; }
current() { status | sed -n 's/^current=\([^ ]*\).*/\1/p'; }
shop() { docker run --rm --network "${COMPOSE_PROJECT_NAME}_edge" curlimages/curl:8.11.1 -sk -m 5 --resolve shop.lab.test:443:10.231.250.10 "https://shop.lab.test${1:-/}"; }
wait_current() { for _ in $(seq 40); do [ "$(current)" = "$1" ] && return 0; sleep 3; done; return 1; }
# The data-plane images are distroless (no shell tools): read volumes through a throwaway container.
state() { docker run --rm -v "${COMPOSE_PROJECT_NAME}_bundles:/b:ro" alpine:3.24 cat /b/state.json; }
wait_event() { for _ in $(seq 40); do state | grep -q "$1" && return 0; sleep 3; done; return 1; }

v1=$(current)
check "a bundle is active" "$v1" "2*"
# 1. Health checks.
for s in waf-proxy waf-agent; do
  check "$s health" "$(docker inspect -f '{{.State.Health.Status}}' "$(dc ps -q $s)")" "healthy"
done
# 2. Origin isolation: only waf-proxy shares the internal origin network.
check "origin network is internal" "$(docker network inspect -f '{{.Internal}}' "${COMPOSE_PROJECT_NAME}_origin")" "true"
check "origin-a unreachable from an edge-network container" "$(docker run --rm --network "${COMPOSE_PROJECT_NAME}_edge" curlimages/curl:8.11.1 -s -o /dev/null -m 5 -w '%{http_code}' http://origin-a:8080/; echo " rc=$?")" "000 rc=@(6|7|28)"
oip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$(dc ps -q origin-a)")
check "origin-a IP unreachable from an edge-network container" "$(docker run --rm --network "${COMPOSE_PROJECT_NAME}_edge" curlimages/curl:8.11.1 -s -o /dev/null -m 5 -w '%{http_code}' "http://$oip:8080/"; echo " rc=$?")" "000 rc=@(7|28)"
check "origin-a has no published ports" "$(docker port "$(dc ps -q origin-a)" | wc -l)" "0"
check "admin API is a Unix socket in the shared volume" "$(docker run --rm -v "${COMPOSE_PROJECT_NAME}_admin_sock:/s:ro" alpine:3.24 stat -c %F /s/admin.sock)" "socket"
check "proxy config has no TCP admin listener" "$(docker run --rm -v "${COMPOSE_PROJECT_NAME}_bundles:/b:ro" alpine:3.24 sh -c 'grep -h "^\s*admin" /b/releases/*/Caddyfile | sort -u')" "@(*admin unix//run/caddy/admin.sock)"
# 3. Rollback demo: a bundle whose site points at a non-existent origin fails its probes.
sed 's#http://origin-a:8080#http://origin-x:8080#' lab/sites.json > /tmp/sites-broken.json
bad_v=$(bash scripts/publish-bundle.sh /tmp/sites-broken.json ../rules/custom lab/pebble-minica.pem 2>/dev/null)
wait_event "\"version\": \"$bad_v\"" && sleep 2
check "broken bundle rejected" "$(state | grep -A3 "\"$bad_v\"" | grep -o '"rejected"' | head -1)" '"rejected"'
check "rolled back to the previous bundle" "$(current)" "$v1"
check "shop still served after rollback" "$(shop /x | cut -d' ' -f1)" "origin=origin-a"
# 4. Tampered bundle: built, then modified before the agent sees it.
dc stop waf-agent >/dev/null 2>&1
t_v=$(bash scripts/publish-bundle.sh lab/sites.json ../rules/custom lab/pebble-minica.pem 2>/dev/null)
docker run --rm --user 65532:65532 -v "${COMPOSE_PROJECT_NAME}_bundles:/b" alpine:3.24 \
  sh -c "echo 'SecRuleEngine Off' >> /b/inbox/$t_v/rules/100-content-type-confusion.conf"
dc start waf-agent >/dev/null 2>&1
wait_event "hash mismatch"
check "tampered bundle refused (hash mismatch)" "$(state | grep -c 'hash mismatch')" "@([1-9]*)"
check "current unchanged after tampering" "$(current)" "$v1"
# 5. Downgrade refused: replay an older valid bundle.
docker run --rm --user 65532:65532 -v "${COMPOSE_PROJECT_NAME}_bundles:/b" alpine:3.24 sh -c "cp -r /b/releases/$v1 /b/inbox/$v1"
wait_event "not newer than current"
check "replayed/downgraded bundle refused" "$(state | grep -c 'not newer than current')" "@([1-9]*)"
# 6. A valid newer bundle applies.
good_v=$(bash scripts/publish-bundle.sh lab/sites.json ../rules/custom lab/pebble-minica.pem 2>/dev/null)
wait_current "$good_v"; check "new valid bundle applied" "$(current)" "$good_v"
# 7. Proxy restart: comes back fail-closed, agent re-applies the current bundle.
dc restart waf-proxy >/dev/null 2>&1
start=$(date +%s); until [ "$(shop /x | cut -d' ' -f1)" = "origin=origin-a" ] || [ $(( $(date +%s) - start )) -gt 120 ]; do sleep 1; done
check "re-applied after proxy restart (seconds to recover)" "$(( $(date +%s) - start ))s" "@([0-9]|[1-9][0-9])s"
check "reapplied event recorded" "$(state | grep -c '"reapplied"')" "@([1-9]*)"
# 8. Backup / restore drill: destroy the volumes, restore, service and version come back.
before=$(current)
backup=$(bash scripts/backup.sh)
check "backup created with checksum" "$(sha256sum -c "$backup.sha256" >/dev/null 2>&1 && echo ok)" "ok"
dc down -v >/dev/null 2>&1
docker volume rm "${COMPOSE_PROJECT_NAME}_bundles" "${COMPOSE_PROJECT_NAME}_caddy_data" "${COMPOSE_PROJECT_NAME}_admin_sock" >/dev/null 2>&1
check "volumes destroyed" "$(docker volume ls -q | grep -c "^${COMPOSE_PROJECT_NAME}_bundles$")" "0"
bash scripts/restore.sh "$backup" --lab >/dev/null 2>&1
wait_current "$before"
check "restored version active" "$(current)" "$before"
start=$(date +%s); until [ "$(shop /x | cut -d' ' -f1)" = "origin=origin-a" ] || [ $(( $(date +%s) - start )) -gt 120 ]; do sleep 2; done
check "shop served after restore" "$(shop /x | cut -d' ' -f1)" "origin=origin-a"
echo "TOTAL: PASS=$pass FAIL=$fail"
[ "$fail" -eq 0 ]
