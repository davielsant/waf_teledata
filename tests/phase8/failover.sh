#!/usr/bin/env bash
# Phase 8 failure injection on the WAF host (run in deploy/), started at the same moment as
# tests/phase8/k6/resilience.js on the load generator. Follows the script's timeline and records
# when each service is down and when it is healthy again.
#   START=<epoch seconds> bash ../tests/phase8/failover.sh [--lab]   (the same START as the k6 run)
set -euo pipefail
cd "$(dirname "$0")/../../deploy"
files=(-f compose.yaml); [ "${1:-}" = "--lab" ] && files+=(-f lab/compose.lab.yaml)
export COMPOSE_PROJECT_NAME=${COMPOSE_PROJECT_NAME:-wafteledata}
dc() { docker compose "${files[@]}" "$@"; }
t0=$(( ${START:?START (epoch seconds, shared with the k6 run) is required} * 1000000000 ))
while [ "$(date +%s%N)" -lt "$t0" ]; do sleep 0.05; done
ms() { echo $(( ($(date +%s%N) - t0) / 1000000 )); }
log() { local m; m=$(ms); printf '%4d.%01d s  %s\n' $((m / 1000)) $((m % 1000 / 100)) "$*"; }
until_s() { while [ "$(ms)" -lt $(( $1 * 1000 )) ]; do sleep 0.2; done; }
healthy() { [ "$(docker inspect -f '{{.State.Health.Status}}' "$(dc ps -q "$1")" 2>/dev/null)" = healthy ]; }
wait_healthy() { until healthy "$1"; do sleep 0.5; done; log "$1 healthy"; }

log "start (baseline)"
until_s 60
dc stop api learning intel-worker ingestor postgres >/dev/null 2>&1
log "control plane stopped: api learning intel-worker ingestor postgres"
until_s 180
dc start postgres >/dev/null 2>&1; wait_healthy postgres
dc start ingestor api intel-worker learning >/dev/null 2>&1
log "control plane started"
wait_healthy api; wait_healthy ingestor
until_s 240
docker restart "$(dc ps -q waf-agent)" >/dev/null
log "waf-agent restarted"
wait_healthy waf-agent
until_s 300
docker restart "$(dc ps -q waf-proxy)" >/dev/null
log "waf-proxy restarted"
wait_healthy waf-proxy
log "done; the load continues until 420 s"
