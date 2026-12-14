#!/usr/bin/env bash
# Installs and starts the WAF Teledata data plane (Phase 1).
#   cd deploy && cp .env.example .env  (set PUBLIC_IP)  && bash scripts/install.sh [--lab]
# Preflight: Docker Engine + Compose v2, openssl, PUBLIC_IP configured on this host, ports 80/443 free on it.
# Generates the bundle signing key pair once (secrets/bundle.key stays on the admin side; only
# secrets/bundle.pub is mounted into waf-agent). Starts fail-closed: every host answers 503 until a
# signed bundle is published with scripts/publish-bundle.sh.
set -euo pipefail
cd "$(dirname "$0")/.."
LAB=0; [ "${1:-}" = "--lab" ] && LAB=1
die() { echo "install: $*" >&2; exit 1; }

command -v docker >/dev/null || die "docker not found"
docker compose version >/dev/null 2>&1 || die "Docker Compose v2 not found"
command -v openssl >/dev/null || die "openssl not found"
[ -f .env ] || die ".env missing: copy .env.example and set PUBLIC_IP"
# shellcheck disable=SC1091
set -a; . ./.env; set +a
[ -n "${PUBLIC_IP:-}" ] || die "PUBLIC_IP not set in .env"
ip -o addr show | grep -qw "inet ${PUBLIC_IP}" || die "PUBLIC_IP ${PUBLIC_IP} is not configured on this host"
if ss -ltnH "( sport = :80 or sport = :443 )" | grep -qE "(${PUBLIC_IP}|0\.0\.0\.0|\*):(80|443)\b"; then
  die "port 80 or 443 already in use on ${PUBLIC_IP}"
fi

files=(-f compose.yaml); [ "$LAB" = 1 ] && files+=(-f lab/compose.lab.yaml)
export COMPOSE_PROJECT_NAME=${COMPOSE_PROJECT_NAME:-wafteledata}
# Classic builder: the build contexts live outside deploy/ (../dataplane).
export COMPOSE_BAKE=false
docker compose "${files[@]}" build

mkdir -p secrets && chmod 700 secrets
if [ ! -f secrets/bundle.key ]; then
  docker run --rm --user "$(id -u):$(id -g)" -v "$PWD/secrets:/out" --entrypoint /usr/local/bin/waf-bundle \
    "${WAF_AGENT_IMAGE:-waf-teledata/agent:phase2}" keygen -out /out/bundle
  echo "install: generated secrets/bundle.key (keep it off the data-plane host in production) and bundle.pub"
fi
# Database passwords (Docker secrets; files are bind-mounted one by one, the directory stays 0700).
for f in pg_superuser_password pg_migrator_password pg_ingestor_password; do
  [ -f "secrets/$f" ] || { openssl rand -hex 32 > "secrets/$f"; chmod 644 "secrets/$f"; }
done

docker compose "${files[@]}" up -d
for _ in $(seq 60); do
  state=$(docker inspect -f '{{.State.Health.Status}}' "$(docker compose "${files[@]}" ps -q waf-proxy)" 2>/dev/null || true)
  [ "$state" = healthy ] && { echo "install: waf-proxy healthy (fail-closed until a bundle is published)"; exit 0; }
  sleep 2
done
die "waf-proxy did not become healthy"
