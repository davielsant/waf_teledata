#!/usr/bin/env bash
# Creates, once, the private CA and the server certificate PostgreSQL serves on the internal network
# (ADR-0020, L-025): secrets/pg_ca.crt (every database client verifies the server with it),
# secrets/pg_server.crt and secrets/pg_server.key (name "postgres", as the services reach it).
# The CA key is kept only to issue a new server certificate (rerun with RENEW=1).
#   bash scripts/pg-tls.sh            (from deploy/; install.sh runs it)
set -euo pipefail
cd "$(dirname "$0")/.."
command -v openssl >/dev/null || { echo "pg-tls: openssl not found" >&2; exit 1; }
mkdir -p secrets && chmod 700 secrets
days=${PG_TLS_DAYS:-3650}
if [ ! -f secrets/pg_ca.crt ]; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days "$days" -sha256 \
    -subj "/CN=WAF Teledata database CA" -keyout secrets/pg_ca.key -out secrets/pg_ca.crt 2>/dev/null
  chmod 600 secrets/pg_ca.key
  chmod 644 secrets/pg_ca.crt
  echo "pg-tls: created secrets/pg_ca.crt (database CA)"
fi
if [ ! -f secrets/pg_server.crt ] || [ "${RENEW:-0}" = 1 ]; then
  [ -f secrets/pg_ca.key ] || { echo "pg-tls: secrets/pg_ca.key is missing; cannot issue a server certificate" >&2; exit 1; }
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=postgres" \
    -keyout "$tmp/server.key" -out "$tmp/server.csr" 2>/dev/null
  printf 'subjectAltName=DNS:postgres\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\n' > "$tmp/ext"
  openssl x509 -req -in "$tmp/server.csr" -CA secrets/pg_ca.crt -CAkey secrets/pg_ca.key -CAcreateserial \
    -CAserial "$tmp/serial" -days "$days" -sha256 -extfile "$tmp/ext" -out secrets/pg_server.crt 2>/dev/null
  install -m 600 "$tmp/server.key" secrets/pg_server.key
  chmod 644 secrets/pg_server.crt
  echo "pg-tls: issued secrets/pg_server.crt for postgres (restart postgres to load it)"
fi
