#!/usr/bin/env bash
# Restores a backup made by backup.sh (volumes, database, secrets/ and .env), then starts the stack.
# Works on a rebuilt host (nothing but the images and this checkout) and over a running install.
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
# Configuration first: secrets/ and .env (addresses) are needed by every compose command below, and
# on a rebuilt host they exist only in the archive.
rm -rf secrets.restore && mkdir secrets.restore && tar -C secrets.restore -xzf "$work/secrets.tar.gz"
rm -rf secrets && mv secrets.restore/secrets secrets && chmod 700 secrets
if [ -f secrets.restore/.env ]; then mv secrets.restore/.env .env; fi
rmdir secrets.restore

# Every service stops: nothing may use the volumes or the database while they are replaced.
docker compose "${files[@]}" stop
# Let Compose create missing volumes (with its labels), so later "down -v" manages them normally.
docker compose "${files[@]}" up --no-start waf-proxy waf-agent >/dev/null
for v in bundles caddy_data; do
  docker run --rm --network none -v "${COMPOSE_PROJECT_NAME}_${v}:/v" -v "$work:/in:ro" alpine:3.24 \
    sh -c "find /v -mindepth 1 -delete && tar -C /v --numeric-owner -xzf /in/${v}.tar.gz"
done
# Database before any service that uses it: only PostgreSQL runs (a fresh volume gets the roles from
# init-roles.sh with the restored passwords); the schema is replaced by the dump, which carries its
# own migration version, so "migrate" finds nothing to do. Any restore error stops the script.
docker compose "${files[@]}" up -d postgres
pg=$(docker compose "${files[@]}" ps -q postgres)
for _ in $(seq 60); do docker exec "$pg" pg_isready -U postgres -d waf -q && break; sleep 2; done
docker exec -i "$pg" psql -v ON_ERROR_STOP=1 -q -U postgres -d waf   -c "DROP SCHEMA public CASCADE" -c "CREATE SCHEMA public AUTHORIZATION waf_migrator" -c "REVOKE ALL ON SCHEMA public FROM PUBLIC"
docker exec -i "$pg" pg_restore -U postgres -d waf --no-owner --role=waf_migrator --exit-on-error < "$work/postgres.dump"
docker compose "${files[@]}" up -d
echo "restored from $archive"
