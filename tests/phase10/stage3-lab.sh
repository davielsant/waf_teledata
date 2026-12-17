#!/usr/bin/env bash
# Phase 10 stage 3 on the lab (run on the WAF host from deploy/, detached from any SSH session):
#   setsid nohup bash ../tests/phase10/stage3-lab.sh > ~/stage3-lab.log 2>&1 &
# Build, backup, upgrade (data plane first), second node, go-ftw on the product image, the stage 3
# e2e tests of stages 3, 2 and 1 and the Phase 9 and Phase 7 regressions. Each step's result goes to $OUT;
# ~/stage3-lab.done holds the number of failed steps.
set -uo pipefail
export COMPOSE_PROJECT_NAME=wafteledata
OUT=${OUT:-$HOME/stage3-results}
mkdir -p "$OUT"
DC="docker compose -f compose.yaml -f lab/compose.lab.yaml"
N2="docker compose -p wafnode2 --env-file node/.env -f node/compose.yaml -f lab/node2.lab.yaml"
fails=0
step() { # step <name> <command...>
  local name=$1; shift
  echo "== $(date -u +%H:%M:%S) $name"
  if "$@" > "$OUT/$name.txt" 2>&1; then echo "   ok"; else echo "   FAILED (see $OUT/$name.txt)"; fails=$((fails + 1)); fi
}
healthy() { # healthy <service...>: wait until every listed service is healthy
  for _ in $(seq 60); do
    local n=0
    for s in "$@"; do $DC ps --format '{{.Service}} {{.Status}}' "$s" | grep -q healthy && n=$((n + 1)); done
    [ "$n" = "$#" ] && return 0
    sleep 3
  done
  return 1
}
upgrade() {
  bash scripts/backup.sh &&
  $DC up -d --no-deps waf-proxy waf-agent && healthy waf-proxy waf-agent &&
  $DC up -d && sleep 10 && healthy api ingestor && $DC logs migrate | tail -3 &&
  $N2 up -d && $DC ps --format '{{.Service}} {{.Image}} {{.Status}}' && $N2 ps --format '{{.Service}} {{.Image}} {{.Status}}'
}
step build $DC build
step upgrade upgrade
step ftw env FTW_IMAGE=waf-teledata/proxy:phase10 bash ../tests/phase2/ftw-product.sh
cp /tmp/ftw-product.txt "$OUT/ftw-full.txt" 2>/dev/null
step e2e-stage3 python3 ../tests/phase10/e2e_stage3.py
step e2e-stage2 python3 ../tests/phase10/e2e_stage2.py
step e2e-stage1 python3 ../tests/phase10/e2e_stage1.py
step regression-phase9 python3 ../tests/phase9/e2e.py
step regression-phase7 python3 ../tests/phase7/e2e.py
$DC ps --format '{{.Service}} {{.Image}} {{.Status}}' > "$OUT/lab-stack.txt"; $N2 ps --format '{{.Service}} {{.Image}} {{.Status}}' >> "$OUT/lab-stack.txt"
echo "failed steps: $fails"
echo "$fails" > "$HOME/stage3-lab.done"
