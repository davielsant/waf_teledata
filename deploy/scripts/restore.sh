#!/usr/bin/env bash
# Restores a backup made by backup.sh into the data-plane volumes and secrets/, then starts the stack.
#   bash scripts/restore.sh backups/waf-backup-<UTC>.tar.gz [--lab]
# Checksums are verified before anything is touched. The proxy starts fail-closed and waf-agent
# re-applies the restored current bundle (after verifying its signature again).
set -euo pipefail
cd "$(dirname "$0")/.."
archive=${1:?usage: restore.sh <backup.tar.gz> [--lab]}
files=(-f compose.yaml); [ "${2:-}" = "--lab" ] && files+=(-f lab/compose.lab.yaml)
export COMPOSE_PROJECT_NAME=${COMPOSE_PROJECT_NAME:-wafteledata}
sha256sum -c "$archive.sha256"
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
tar -C "$work" -xzf "$archive"
(cd "$work" && sha256sum -c MANIFEST.sha256)

docker compose "${files[@]}" stop waf-agent waf-proxy
# Let Compose create missing volumes (with its labels), so later "down -v" manages them normally.
docker compose "${files[@]}" up --no-start waf-proxy waf-agent >/dev/null
for v in bundles caddy_data; do
  docker run --rm --network none -v "${COMPOSE_PROJECT_NAME}_${v}:/v" -v "$work:/in:ro" alpine:3.24 \
    sh -c "find /v -mindepth 1 -delete && tar -C /v --numeric-owner -xzf /in/${v}.tar.gz"
done
rm -rf secrets.restore && mkdir secrets.restore && tar -C secrets.restore -xzf "$work/secrets.tar.gz"
rm -rf secrets && mv secrets.restore/secrets secrets && rmdir secrets.restore && chmod 700 secrets
docker compose "${files[@]}" up -d
# Database: restore the dump into the running PostgreSQL (schema objects are replaced).
for _ in $(seq 60); do docker exec "$(docker compose "${files[@]}" ps -q postgres)" pg_isready -U postgres -d waf -q && break; sleep 2; done
docker exec -i "$(docker compose "${files[@]}" ps -q postgres)" pg_restore -U postgres -d waf --clean --if-exists --no-owner --role=waf_migrator < "$work/postgres.dump"
echo "restored from $archive"
