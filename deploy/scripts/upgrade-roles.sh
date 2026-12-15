#!/usr/bin/env bash
# Creates the database roles added after the first installation (L-031): the PostgreSQL init script
# runs only on an empty volume. Idempotent; run in deploy/ before "docker compose up" of a new phase.
#   bash scripts/upgrade-roles.sh [--lab]
set -euo pipefail
cd "$(dirname "$0")/.."
compose=(docker compose -f compose.yaml)
[ "${1:-}" = "--lab" ] && compose+=(-f lab/compose.lab.yaml)
export COMPOSE_PROJECT_NAME=${COMPOSE_PROJECT_NAME:-wafteledata}
for r in api intel learning; do
  f="secrets/pg_${r}_password"
  [ -s "$f" ] || { openssl rand -hex 32 > "$f"; chmod 644 "$f"; echo "generated $f"; }
done
"${compose[@]}" up -d postgres >/dev/null
for _ in $(seq 1 30); do
  "${compose[@]}" exec -T postgres pg_isready -U postgres -d waf >/dev/null 2>&1 && break
  sleep 2
done
for r in api intel learning; do
  pw=$(cat "secrets/pg_${r}_password")
  "${compose[@]}" exec -T postgres psql -v ON_ERROR_STOP=1 -U postgres -d waf -v role="waf_${r}" -v pw="$pw" <<'SQL'
SELECT NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = :'role') AS missing \gset
\if :missing
  CREATE ROLE :"role" LOGIN PASSWORD :'pw' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
  \echo created role :role
\else
  \echo role :role exists
\endif
SQL
done
