# CLAUDE.md — WAF AI Enterprise

Permanent working instructions for this repository. The full product specification is in `docs/SPEC.md` (to be added by the project owner). The Phase 0 design is in `docs/phase0/`.

## Current phase

**Phase 10 — category A limitations (stages 1-7 of 7 done; final report `docs/phase10/final-report.md`).** Roadmap complete (Phases 0–9). Phases 0–9 closed (tags `phase-0-complete` … `phase-9-complete`; criteria in `docs/phaseN/acceptance-criteria.md`, Phase 0 in `docs/phase0/12-phase0-acceptance-criteria.md`). Threat intel: `intel-worker` + API snapshot + `waf_intel` (ADR-0011). Behaviour: `wafbehavior` (`waf_ratelimit`, `waf_bot`; ADR-0012); state shared between nodes through `waf-agent` and `/api/node/state`, challenge key `secrets/challenge_key` (ADR-0018). Learning: `learning/` (`waf-learn`, role `waf_learning`, candidates → human approval → `rule_versions` (shadow, then promoted) → bundle `rules/sites/<site>/`; ADR-0013, ADR-0019). Advanced protection: `waf_api` (OpenAPI, `dataplane/apischema`), `waf_bot` challenge mode, response engine in the API (`controlplane/response`, intel source `auto-response`; ADR-0014). Commercial readiness: provider organization + `platform` role, per-organization publication (`published_config`) and intel (`threat_indicators.org_id`), pull-mode nodes (`deploy/node/compose.yaml`), usage metering (`usage_records`; ADR-0015). Operations: `docs/operations/runbook.md`; images on Debian 13 distroless; CI gates Trivy (CRITICAL) and govulncheck (`docs/audit/accepted-vulnerabilities.txt`). Dashboard: `controlplane/api` + `web/` (ADR-0010), served on `MGMT_IP` only; TOTP or WebAuthn keys, PostgreSQL over TLS only, optional control-only host (`deploy/control-only.yaml`; ADR-0020). Product data plane: `dataplane/` (proxy image `dataplane/caddy/Dockerfile`, entry point `waf-start`, `waf-agent`, signed bundles) deployed with `deploy/compose.yaml`; shared address between nodes `deploy/ha.yaml` (keepalived), node pools per organization (ADR-0021). Security events: `waf_events` writer → spool → `controlplane` ingestor → PostgreSQL (ADR-0009).

## Non-negotiable rules

1. Never claim implementation without working code, or claim that tests passed without running them. Store evidence in `docs/evidence/phase-N/`.
2. Never invent metrics, benchmarks or capacity figures. Dashboards show only real collected data.
3. Never silently disable a security control, bypass the WAF, or add a path to origins that skips inspection. Inspection fails closed (ADR-0004).
4. Never expose internal services (PostgreSQL, Valkey, OpenSearch, Prometheus, the Caddy admin API) publicly. Bind host ports to explicit interface IPs only.
5. Never introduce a mandatory paid service, API or license. Check every new dependency against `docs/phase0/08-dependency-license-inventory.md` §5 and add it there.
6. Generated rules never reach production without human approval (ADR-0007).
7. Never modify production infrastructure or configuration without explicit authorization from the project owner.
8. The data plane must not make synchronous calls to control-plane services while serving requests (ADR-0001).
9. Use narrowly scoped CRS exclusions. Never disable whole rule categories to fix false positives.
10. Never log credentials, cookies, tokens or request bodies by default. Redact at the source.

## Repository layout

```
dataplane/      Caddy custom build + Go modules (waf_intel, waf_ratelimit, waf_bot, waf_events) + waf-agent
controlplane/   Go: api, ingestor, intel-worker; shared packages
web/            React + TypeScript dashboard
learning/       Go learning engine (waf-learn: clustering, candidate rules, replay; ADR-0013)
rules/          official/ custom/ generated/ testing/ approved/ production/
deploy/         docker compose, env templates, nftables samples, install/upgrade/backup scripts
db/migrations/  golang-migrate SQL migrations
poc/            Phase 0 proof-of-concepts (not production code)
tests/          cross-component, attack corpus, load tests (k6)
docs/           phase0 design, adr/, testing/, operations/, evidence/
sbom/           generated SBOMs
```

## Conventions

- Go: `slog` JSON logging, `context` everywhere, errors wrapped with `%w`, no panics on request paths. `go test -race` must pass.
- Every tenant-owned table has `org_id`, RLS enabled and forced. `org_id` comes from the session only.
- Every privileged API action writes an audit record.
- Pin versions (Go modules, npm lockfile, Python lock, container digests).
- Architecture changes need an ADR in `docs/adr/`.
- Update `docs/KNOWN_LIMITATIONS.md` when you find a limitation.
- Git: checkpoint commit and tag `phase-N-complete` at each phase gate.

## Dev environment notes

- Developer workstation: Windows 10 + Docker. Go is not installed locally, so build Go inside Docker (`golang` image).
- Production target: Linux (Debian/Ubuntu LTS) + Docker Engine + Compose v2.
