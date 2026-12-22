#!/usr/bin/env bash
# Phase 2 database integration test (lab). Starts a throwaway PostgreSQL 17 with the production role
# setup (deploy/postgres/init-roles.sh), applies db/migrations with golang-migrate (up, down, up), and
# runs the control-plane integration tests: ingestor (idempotence, RLS, insert-only role) and the
# dashboard API (authentication, MFA, CSRF, RBAC matrix, tenant isolation, audit chain, publishing) and
# threat intelligence (feed worker outage/removal/privileges, snapshot corroboration/expiry), and the
# learning engine and workflow (role privileges, approval, versions, rollback, reproducible replay).
#   bash tests/phase2/db-test.sh      (from the repository root)
set -euo pipefail
cd "$(dirname "$0")/../.."
PG=postgres@sha256:1eff563f6c868b9b433566e9f3cf6e5c79fbd3b95bf70ec7277d376cdbfc50d7
MIGRATE=migrate/migrate@sha256:76cc2074cb6642631f34a898ced71e6aeaa6b1a4d78c4daa743275a22e0c5be7
net=waf-dbtest-$$; sec=$(mktemp -d)
cleanup() { docker rm -f "$net-pg" >/dev/null 2>&1; docker network rm "$net" >/dev/null 2>&1; rm -rf "$sec"; }
trap cleanup EXIT
for f in pg_superuser_password pg_migrator_password pg_ingestor_password pg_api_password pg_intel_password pg_learning_password; do
  openssl rand -hex 24 > "$sec/$f"
done
chmod 755 "$sec" && chmod 644 "$sec"/*
docker network create --internal "$net" >/dev/null
docker run -d --name "$net-pg" --network "$net" \
  -e POSTGRES_DB=waf -e POSTGRES_USER=postgres -e POSTGRES_PASSWORD_FILE=/run/secrets/pg_superuser_password \
  -v "$sec:/run/secrets:ro" -v "$PWD/deploy/postgres/init-roles.sh:/docker-entrypoint-initdb.d/10-roles.sh:ro" \
  "$PG" >/dev/null
# Over TCP: the image's temporary init server listens on the Unix socket only, so a socket check
# can pass before the real server is up.
for _ in $(seq 60); do docker exec "$net-pg" pg_isready -h 127.0.0.1 -U postgres -d waf -q && break; sleep 1; done
sleep 2
mig="postgres://waf_migrator:$(cat "$sec/pg_migrator_password")@$net-pg:5432/waf?sslmode=disable"
ing="postgres://waf_ingestor:$(cat "$sec/pg_ingestor_password")@$net-pg:5432/waf?sslmode=disable"
api="postgres://waf_api:$(cat "$sec/pg_api_password")@$net-pg:5432/waf?sslmode=disable"
intel="postgres://waf_intel:$(cat "$sec/pg_intel_password")@$net-pg:5432/waf?sslmode=disable"
learning="postgres://waf_learning:$(cat "$sec/pg_learning_password")@$net-pg:5432/waf?sslmode=disable"
m() { docker run --rm --network "$net" -v "$PWD/db/migrations:/migrations:ro" "$MIGRATE" -path /migrations -database "$mig" "$@"; }
m up && m down -all && m up && echo "MIGRATIONS up/down/up: OK"
# The test network is internal (no Internet): fetch the Go modules first, outside it.
for mod in controlplane learning; do
  docker run --rm -v gomodcache:/go/pkg/mod -v "$PWD:/repo" -w "/repo/$mod" golang:1.27.5-bookworm go mod download
done
docker run --rm --network "$net" -v gomodcache:/go/pkg/mod -v "$PWD:/repo" -w /repo/controlplane \
  -e TEST_DATABASE_URL="$ing" -e TEST_ADMIN_DATABASE_URL="$mig" -e TEST_API_DATABASE_URL="$api" -e TEST_INTEL_DATABASE_URL="$intel" golang:1.27.5-bookworm \
  go test -count=1 -race -v ./... 2>&1 | grep -E "^(=== RUN|--- |ok|FAIL|PASS)|_test.go"
# Learning engine (ADR-0013): role privileges, pipeline, reproducible replay.
docker run --rm --network "$net" -v gomodcache:/go/pkg/mod -v "$PWD:/repo" -w /repo/learning \
  -e TEST_ADMIN_DATABASE_URL="$mig" -e TEST_LEARNING_DATABASE_URL="$learning" golang:1.27.5-bookworm \
  go test -count=1 -race -v ./... 2>&1 | grep -E "^(=== RUN|--- |ok|FAIL|PASS)|_test.go"
