#!/usr/bin/env bash
# CRS regression (go-ftw, 4,987 tests) against the PRODUCT proxy image (dataplane/caddy/Dockerfile),
# reusing the Phase 0 harness in poc/coraza-caddy/ftw. The own rules shipped in bundles are mounted
# where the harness Caddyfile includes them.
#   FTW_IMAGE=waf-teledata/proxy:phase2 bash tests/phase2/ftw-product.sh
set -uo pipefail
export MSYS_NO_PATHCONV=1
root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root/poc/coraza-caddy/ftw" || exit 1
export FTW_IMAGE=${FTW_IMAGE:-waf-teledata/proxy:phase2} WAF_RX_ENGINE=re2
cat > /tmp/ftw-product.override.yml <<EOF
services:
  caddy:
    volumes:
      - $root/rules/custom/100-content-type-confusion.conf:/etc/caddy/teledata-rules.conf:ro
EOF
docker compose -f docker-compose.yml -f /tmp/ftw-product.override.yml run --rm ftw 2>&1 | sed 's/\x1b\[[0-9;]*m//g' | tee /tmp/ftw-product.txt | grep -E "total tests|ignored|failed to run|successful|Error"
rc=${PIPESTATUS[0]}
docker compose -f docker-compose.yml -f /tmp/ftw-product.override.yml down -v >/dev/null 2>&1
exit "$rc"
