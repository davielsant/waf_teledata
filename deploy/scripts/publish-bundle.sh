#!/usr/bin/env bash
# Builds a signed bundle from a site list and drops it into the agent's inbox.
#   bash scripts/publish-bundle.sh <sites.json> [rules-dir] [acme-ca-root.pem]
# The private key is passed on stdin to a short-lived waf-bundle container running as the data-plane
# user; it is never stored in a volume or mounted into waf-proxy / waf-agent.
set -euo pipefail
cd "$(dirname "$0")/.."
sites=$(realpath "${1:?usage: publish-bundle.sh sites.json [rules-dir] [ca-root.pem]}")
rules=$(realpath "${2:-../rules/custom}")
caroot=${3:-}
export COMPOSE_PROJECT_NAME=${COMPOSE_PROJECT_NAME:-wafteledata}
[ -f secrets/bundle.key ] || { echo "secrets/bundle.key missing: run install.sh first" >&2; exit 1; }
args=(build -sites /in/sites.json -rules /in/rules -key /dev/stdin -out /bundles/inbox)
mounts=(-v "$sites:/in/sites.json:ro" -v "$rules:/in/rules:ro" -v "${COMPOSE_PROJECT_NAME}_bundles:/bundles")
if [ -n "$caroot" ]; then
  mounts+=(-v "$(realpath "$caroot"):/in/ca-root.pem:ro"); args+=(-ca-root /in/ca-root.pem)
fi
docker run --rm -i --network none --read-only --user 65532:65532 "${mounts[@]}" \
  --entrypoint /usr/local/bin/waf-bundle "${WAF_AGENT_IMAGE:-waf-teledata/agent:phase10}" "${args[@]}" < secrets/bundle.key
