#!/usr/bin/env bash
# Runs govulncheck (reachability analysis) on every Go module and fails on any vulnerability that is
# not accepted with a reason in docs/audit/accepted-vulnerabilities.txt (Phase 8).
#   bash tests/phase8/vulncheck.sh      (repository root; needs Go and network for the vuln DB)
set -euo pipefail
cd "$(dirname "$0")/../.."
command -v govulncheck >/dev/null || go install golang.org/x/vuln/cmd/govulncheck@v1.11.0
accepted=$(grep -oE '^GO-[0-9]{4}-[0-9]+' docs/audit/accepted-vulnerabilities.txt | sort -u)
status=0
for m in dataplane dataplane/caddy/rxengine dataplane/caddy/inspectlimit dataplane/caddy/wafevents dataplane/caddy/wafintel \
         dataplane/caddy/wafbehavior controlplane learning tests/json-corpus; do
  found=$(cd "$m" && govulncheck ./... 2>&1 | grep -oE '^Vulnerability #[0-9]+: GO-[0-9]{4}-[0-9]+' | grep -oE 'GO-[0-9]{4}-[0-9]+' | sort -u || true)
  new=$(comm -23 <(echo "$found" | sed '/^$/d') <(echo "$accepted"))
  if [ -n "$new" ]; then echo "$m: NOT ACCEPTED: $(echo "$new" | tr '\n' ' ')"; status=1
  else echo "$m: ok ($(echo "$found" | sed '/^$/d' | wc -l) accepted)"; fi
done
exit $status
