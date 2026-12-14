#!/usr/bin/env bash
# Backs up the data plane: bundles (releases + state), Caddy data (certificates, ACME account) and
# secrets/ (signing key pair). Output: backups/waf-backup-<UTC>.tar.gz (mode 0600) + .sha256.
# The archive contains the bundle signing key: store it encrypted and off-host.
set -euo pipefail
cd "$(dirname "$0")/.."
export COMPOSE_PROJECT_NAME=${COMPOSE_PROJECT_NAME:-wafteledata}
ts=$(date -u +%Y%m%dT%H%M%SZ)
mkdir -p backups && chmod 700 backups
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
for v in bundles caddy_data; do
  docker run --rm --network none -v "${COMPOSE_PROJECT_NAME}_${v}:/v:ro" -v "$work:/out" alpine:3.24 \
    tar -C /v --numeric-owner -czf "/out/${v}.tar.gz" .
done
tar -C . -czf "$work/secrets.tar.gz" secrets
out="backups/waf-backup-${ts}.tar.gz"
(cd "$work" && sha256sum ./*.tar.gz > MANIFEST.sha256 && tar -czf - ./*.tar.gz MANIFEST.sha256) > "$out"
chmod 600 "$out"
sha256sum "$out" > "$out.sha256"
echo "$out"
