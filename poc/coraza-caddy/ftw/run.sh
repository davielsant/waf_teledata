#!/usr/bin/env bash
# Runs the CRS go-ftw regression suite against the PoC image (build it first with ../test.sh).
set -uo pipefail
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")"
OUT=../out; mkdir -p "$OUT"
docker compose run --rm ftw 2>&1 | tee "$OUT/ftw${FTW_CADDYFILE:+-$FTW_CADDYFILE}.txt"
rc=${PIPESTATUS[0]}
docker compose logs caddy > "$OUT/ftw-caddy-stdout.log" 2>&1
docker compose down -v > /dev/null 2>&1
exit "$rc"
