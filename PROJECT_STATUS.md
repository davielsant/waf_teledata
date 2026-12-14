# PROJECT_STATUS — resume point

Last updated: 2026-12-14. **Phases 0 and 1 complete** (tags `phase-0-complete`, `phase-1-complete`). **Current phase: Phase 2 — operational WAF (not started).**

## Phase 1 outcome (installable reverse proxy)

- `dataplane/`: the product data plane.
  - `waf-proxy` image (`caddy/Dockerfile`): Caddy + coraza-caddy + CRS 4.25.2 + RE2 operator + `inspect_limit`. Fail-closed bootstrap; health check binary.
  - `bundle`: Ed25519-signed bundles.
  - `sitecfg`: validated site list → Caddyfile.
  - `agent` / `cmd/waf-agent`: verify, release, load through the admin Unix socket, probe, roll back, re-apply after a restart.
  - `cmd/waf-bundle`: keygen, build.
  - `cmd/lab-origin`: lab only.
- `deploy/`:
  - hardened `compose.yaml` and lab overlay (two origins, Pebble ACME CA);
  - `scripts/` install, publish-bundle, backup, restore;
  - `nftables/` origin-protection sample.
- CI: `.github/workflows/ci.yml` (gofmt/vet/test -race, image builds, fail-closed check, shellcheck). Green on GitHub.
- Acceptance: `docs/phase1/acceptance-criteria.md`, 15/15. Evidence `docs/evidence/phase-1/2026-12-14/`: client 17/17, host 22/22, nmap shows only 22/80/443.
- Operations guide: `docs/operations/deploy-data-plane.md`.

## Residual items

| Item | Tracked | Phase |
|---|---|---|
| JSON with hundreds of fields over its latency target (+307 ms p95 for 904 fields) | PERFORMANCE_AUDIT §10, R17, L-015 | Sizing: Phase 8 |
| Signing key on the WAF host in the lab | L-020 | Phase 3 (API signs bundles) |
| ACME only tested with Pebble | L-021 | First production site |
| Origin firewall for external origins untested | L-022 | Origin onboarding |
| Health endpoint visible on the edge network | L-019 | Accepted |
| Per-client rate limiting | L-018 | Phase 5 |
| Category B data sources; licence of own code | LICENSE_AUDIT | Before Phases 3–4 / before distribution |
| Duplicate modules in `poc/` and `dataplane/caddy/` | TD-17 | Phase 2 cleanup |

## Lab state

The Phase 1 stack is running on `DAVIEL-waf-bench` (172.30.36.110) from `~/p1/deploy` (project `wafteledata`, lab overlay). Ports 80/443/8080 on that VM accept only the load generator (172.30.36.96) through non-persistent `DOCKER-USER` rules (`docs/evidence/phase-1/2026-12-14/lab-firewall.txt`); re-apply them after a reboot. Addresses come from DHCP: check them before use.

## Next concrete task (Phase 2 — operational WAF)

Roadmap scope:
- Coraza + CRS, detection/blocking per site, PL per site;
- exclusions;
- event module (`waf_events`) with a local spool, and the ingestor.

Start with the `waf_events` Caddy module: structured, redacted security events written to a local spool (ADR-0005). Fix L-010 (hostname in events) and S-03 (redaction at the source). Then add per-site scoped CRS exclusions in `sitecfg`.

Acceptance evidence required:
- go-ftw run;
- Juice Shop + attack corpus blocked;
- a false-positive baseline on a legitimate corpus;
- benchmarks off / detect / block / PL1–4.
