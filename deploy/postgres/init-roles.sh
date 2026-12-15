#!/usr/bin/env bash
# PostgreSQL first-start hook (/docker-entrypoint-initdb.d). Creates the application roles with
# passwords read from Docker secrets. The superuser is used only here and by backups.
#   waf_migrator  owns the schema; used only by the one-shot migrate service
#   waf_ingestor  INSERT on security_events, SELECT for site lookup (doc 05 §2); no BYPASSRLS
#   waf_api       dashboard/API; every query runs under RLS with app.org_id from the session; no BYPASSRLS
#   waf_intel     intel-worker: feed indicators only (no tenant data); no BYPASSRLS
#   waf_learning  learning engine: reads events, writes candidates only (ADR-0007); no BYPASSRLS
set -euo pipefail
mig=$(cat /run/secrets/pg_migrator_password)
ing=$(cat /run/secrets/pg_ingestor_password)
api=$(cat /run/secrets/pg_api_password)
intel=$(cat /run/secrets/pg_intel_password)
learning=$(cat /run/secrets/pg_learning_password)
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  -v mig="$mig" -v ing="$ing" -v api="$api" -v intel="$intel" -v learning="$learning" -v db="$POSTGRES_DB" <<'SQL'
CREATE ROLE waf_migrator LOGIN PASSWORD :'mig' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
CREATE ROLE waf_ingestor LOGIN PASSWORD :'ing' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
CREATE ROLE waf_api LOGIN PASSWORD :'api' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
CREATE ROLE waf_intel LOGIN PASSWORD :'intel' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
CREATE ROLE waf_learning LOGIN PASSWORD :'learning' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
ALTER DATABASE :"db" OWNER TO waf_migrator;
ALTER SCHEMA public OWNER TO waf_migrator;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
SQL
