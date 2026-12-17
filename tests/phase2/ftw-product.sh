#!/usr/bin/env bash
# CRS regression (go-ftw, 4,987 tests) against the PRODUCT proxy image (dataplane/caddy/Dockerfile),
# reusing the Phase 0 harness in poc/coraza-caddy/ftw. The own rules shipped in bundles are mounted
# where the harness Caddyfile includes them.
#   FTW_IMAGE=waf-teledata/proxy:phase10 bash tests/phase2/ftw-product.sh
set -uo pipefail
export MSYS_NO_PATHCONV=1
root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root/poc/coraza-caddy/ftw" || exit 1
export FTW_IMAGE=${FTW_IMAGE:-waf-teledata/proxy:phase2} WAF_RX_ENGINE=re2
# Every own rule, with the cross-field check (rules 100110/100111) enabled in block mode so the
# operator runs on every CRS test request as well.
{ echo 'SecAction "id:100109,phase:1,pass,t:none,nolog,setvar:tx.teledata_cross_field=block"'; cat "$root"/rules/custom/*.conf; } > /tmp/ftw-teledata-rules.conf
cat > /tmp/ftw-product.override.yml <<EOF
services:
  caddy:
    volumes:
      - /tmp/ftw-teledata-rules.conf:/etc/caddy/teledata-rules.conf:ro
EOF
docker compose -f docker-compose.yml -f /tmp/ftw-product.override.yml run --rm ftw 2>&1 | sed 's/\x1b\[[0-9;]*m//g' | tee /tmp/ftw-product.txt | grep -E "total tests|ignored|failed to run|successful|Error"
rc=${PIPESTATUS[0]}
docker compose -f docker-compose.yml -f /tmp/ftw-product.override.yml down -v >/dev/null 2>&1
exit "$rc"
