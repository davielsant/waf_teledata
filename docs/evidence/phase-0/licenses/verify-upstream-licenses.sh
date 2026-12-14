#!/usr/bin/env bash
# P0-07: verify the licence of every software component in docs/phase0/08 at its upstream repository.
# For each repo: version = pinned tag if given, else the latest GitHub release (or latest tag); licence =
# GitHub's licence detection (SPDX id) for the repository at that ref, plus the licence file path and blob sha.
# Needs an authenticated `gh`. Output: CSV on stdout.
set -uo pipefail
echo "component,repo,ref,spdx,license_file,file_sha,checked_utc"
while IFS=, read -r name repo pin; do
  [ -z "$name" ] && continue
  ref=$pin
  if [ -z "$ref" ]; then
    ref=$(gh api "repos/$repo/releases/latest" --jq .tag_name 2>/dev/null || true)
    [ -z "$ref" ] && ref=$(gh api "repos/$repo/tags?per_page=1" --jq '.[0].name' 2>/dev/null || true)
  fi
  lic=$(gh api "repos/$repo/license?ref=$ref" --jq '[.license.spdx_id, .path, .sha] | @csv' 2>/dev/null | tr -d '"')
  [ -z "$lic" ] && lic="NOT-FOUND,,"
  echo "$name,$repo,$ref,$lic,$(date -u +%FT%TZ)"
done <<'LIST'
Caddy,caddyserver/caddy,v2.11.9
Coraza,corazawaf/coraza,v3.8.1
coraza-caddy,corazawaf/coraza-caddy,v2.6.2
OWASP CRS,coreruleset/coreruleset,v4.25.2
Go toolchain,golang/go,go1.27.5
go-re2,wasilibs/go-re2,v1.6.0
RE2,google/re2,
PostgreSQL,postgres/postgres,
Valkey,valkey-io/valkey,
React,facebook/react,
TypeScript,microsoft/TypeScript,
Vite,vitejs/vite,
Python (CPython),python/cpython,
scikit-learn,scikit-learn/scikit-learn,
numpy,numpy/numpy,
pandas,pandas-dev/pandas,
golang-migrate,golang-migrate/migrate,
pgx,jackc/pgx,
chi,go-chi/chi,
Docker Engine (Moby),moby/moby,
Docker Compose v2,docker/compose,
Prometheus,prometheus/prometheus,
Grafana,grafana/grafana,
OpenSearch,opensearch-project/OpenSearch,
Wazuh,wazuh/wazuh,
MISP,MISP/MISP,
llama.cpp,ggml-org/llama.cpp,
Ollama,ollama/ollama,
wireguard-go,WireGuard/wireguard-go,
OWASP ZAP,zaproxy/zaproxy,
OWASP Juice Shop,juice-shop/juice-shop,
OWASP WebGoat,WebGoat/WebGoat,
OWASP crAPI,OWASP/crAPI,
go-ftw,coreruleset/go-ftw,
albedo,coreruleset/albedo,v0.3.0
k6,grafana/k6,v2.4.0
Syft,anchore/syft,
Grype,anchore/grype,
Trivy,aquasecurity/trivy,
govulncheck,golang/vuln,
quic-go,quic-go/quic-go,
ModSecurity v3,owasp-modsecurity/ModSecurity,
NGINX,nginx/nginx,
coraza-wasilibs,corazawaf/coraza-wasilibs,v0.3.0
wazero,tetratelabs/wazero,v1.12.0
xcaddy,caddyserver/xcaddy,v0.4.7
LIST
