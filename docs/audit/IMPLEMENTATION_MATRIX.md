# Implementation Matrix

Date: 2026-12-14 (updated after the JSON engine work, second pass). First pass checked against commit `8d326cc`.

Status codes (from the audit brief):
1 = implemented and tested · 2 = partial · 3 = code exists, not integrated · 4 = documentation/design only · 5 = does not exist · 6 = exists with defects or risks · 7 = cannot be verified yet.

Rule used: a feature counts as implemented only if working code exists **and** a test ran against it. A directory, design section or `.gitkeep` does not count.

## Repository reality

Tracked files: 129 at `8d326cc`. Code exists only in `poc/` (PoC + test harnesses). `controlplane/`, `dataplane/`, `web/`, `learning/`, `db/migrations/`, `deploy/`, `tests/`, `sbom/` and every `rules/*/` folder contain only `.gitkeep`. There is no CI configuration (no `.github/`).

## Phase 0 — Architecture and validation

| Feature | Status | Evidence / location |
|---|---|---|
| Architecture docs 01–05, 07, 09–11 | 1 | `docs/phase0/`, approved by the organization 2026-12-14 (`docs/evidence/phase-0/organization-signoff-2026-12-14.md`) |
| Threat model | 1 | `docs/phase0/06-threat-model.md`, approved 2026-12-14 |
| ADR-0001…0008 | 1 | `docs/adr/`, all accepted (ADR-0002 and ADR-0008 on 2026-12-14) |
| Reproducible PoC build (pinned Caddy/coraza-caddy/xcaddy, CRS by checksum, base images by digest) | 1 | `poc/coraza-caddy/Dockerfile` (adopted build, 2026-12-14) |
| CRS PL1–PL4, two sites (detect / block), unknown host 421 | 1 | `poc/coraza-caddy/test.sh`, `docs/evidence/phase-0/poc-coraza-caddy/report.txt`; Linux run 108/3 (3 = known PL ≥ 2 false positives, L-009) |
| h1/h2/h3 parity | 1 | `test.sh` + `h3client/` |
| Hot reload stability | 1 | 1,000-reload soak, `report-soak-1000.txt` |
| CRS regression (go-ftw) | 1 / 6 | 4,987 tests, 0 failures, 45 ignored. 10 ignores are marked "TODO investigate" with no reason (`ftw/ftw.yml`) |
| Latency baseline | 2 | RESULTS.md §4.1–4.4. No dedicated reference hardware |
| JSON performance | 1 / 6 | Root cause located; native RE2 operator + per-site limits implemented and tested (ADR-0008). Residual per-field cost and criterion 6 deviation documented |
| Engine comparison (ModSecurity v3) | 1 | Same harness, same CRS 4.25.2, equivalent policy: ModSecurity 3–5× slower; same CRS detection (`docs/evidence/phase-0/json-engine/2026-12-14/`) |
| RE2 `@rx` operator (own, cgo) | 1 | `poc/coraza-caddy/rxengine/`: unit + differential tests (`-race`), go-ftw 4,987/0 (3 runs), corpus 40/40 |
| Own JSON corpus (benign, attacks, encodings, content types, limits) | 1 | `tests/json-corpus/` (40 cases) |
| Content-type confusion rule 100100 | 1 | `poc/coraza-caddy/teledata-rules.conf`; corpus + go-ftw (no false positives) |
| License verification at source (P0-07) | 1 | `docs/evidence/phase-0/licenses/`: 46 inventory components at upstream, 164 binary modules, data-source terms (2026-12-14) |
| Connector maintenance review | 1 | `docs/evidence/phase-0/connector-maintenance-review.md` |
| Test methodology | 4 | `docs/testing/methodology.md` |
| Lab benchmark harness on two machines | 1 | `poc/coraza-caddy/bench-remote.sh`, evidence 2026-12-11 |

## Phase 1 — Installable reverse proxy

| Feature | Status | Evidence / location |
|---|---|---|
| Docker Compose deployment | 4 | Design in `docs/phase0/10-docker-compose-design.md`; `deploy/` empty |
| Install / upgrade / backup / restore scripts | 5 | — |
| Guided initial configuration | 5 | — |
| TLS / certificate management | 2 | PoC uses Caddy `local_certs` only. No ACME/imported certificates per site |
| Multi-domain routing | 2 | Two hard-coded sites in the PoC Caddyfile |
| Origin protection (origins accept only WAF traffic) | 4 | `docs/phase0/03-network-topology.md`; `deploy/` has no nftables samples |
| Health checks | 5 | — |
| Secrets management | 5 | — |

## Phase 2 — Operational WAF

| Feature | Status | Evidence / location |
|---|---|---|
| Coraza + CRS per site | 2 | PoC only, per-site directives inline in the Caddyfile |
| Independent policies per site (mode, PL, limits, exclusions) | 2 | Mode and PL only, in the PoC |
| Structured security events (`waf_events`) | 4 | ADR-0005. Coraza native log lines lack the hostname (L-010) |
| Custom rules (`rules/custom`) | 5 | Empty folder |
| False-positive handling / scoped exclusions | 5 | — |
| Signed config bundles, atomic apply, rollback | 4 | ADR-0003 |
| Per-site inspection concurrency limit (`inspect_limit`) | 1 | `poc/coraza-caddy/inspectlimit/` unit tests (`-race`) + `tests/dos/inspect-limit.sh` (0 leaks) |
| Fail-closed inspection | 2 | Unknown host → 421, body/argument limit → 400 (`coraza.conf-recommended` 200002–200005). No test of engine failure or config-load failure |
| Request redaction (cookies, tokens, bodies) | 5 | Audit engine is Off in the PoC. `SecAuditLogParts ABIJDEFHZ` in `coraza.conf-recommended` would log headers and bodies if enabled (SECURITY_FINDINGS S-03) |

## Phase 3 — Management UI

| Feature | Status |
|---|---|
| Dashboard, site management, attack events, rule management, threat-intel view | 5 (`web/` empty) |
| Map 1 (estimated IP location) and Map 2 (registrant location of the IP block / ASN) | 5 |
| Management API (Go) | 5 (`controlplane/` empty) |
| Auth, MFA, RBAC, sessions, CSRF, audit | 4 (design only) |
| Database schema / migrations / RLS | 4 (`05-database-schema.md`; `db/migrations/` empty) |

## Phase 4 — Threat intelligence

| Feature | Status |
|---|---|
| Feed ingestion, dedup, confidence, expiry, provenance, correlation, local cache | 4 (doc 04 data flow; source terms not verified, LICENSE_AUDIT §4) |
| Geo/ASN databases | 4 (DB-IP Lite named; licence not re-verified) |

## Phase 5 — Behavioural detection

| Feature | Status |
|---|---|
| Rate limiting (`waf_ratelimit`), bots (`waf_bot`), brute force, scanners, anomalies, campaigns | 5 (`dataplane/` empty). Only the per-site inspection concurrency limit exists (PoC) |

## Phase 6 — Continuous learning

| Feature | Status |
|---|---|
| Local ML (clustering, anomaly detection), candidate rules, historical replay, human approval, rollback | 4 (ADR-0007; `learning/` empty) |

## Phase 7 — Advanced protection

| Feature | Status |
|---|---|
| API security, adaptive challenges, dynamic rules, controlled automatic response | 5 |
| SQLi, XSS, RCE, LFI, scanner UA (CRS) | 1 (PoC attack sample + go-ftw) |
| RFI, PHP, generic, Java, session fixation, protocol, multipart (CRS) | 2 (go-ftw only, no own corpus) |
| Response inspection (data leakage, web shells) | 6 (rules exist in CRS, disabled by default for latency, L-014) |
| SSRF, request smuggling beyond CRS 921, credential stuffing, exfiltration, WebSocket frames | 5 / 4 |
| IP / ASN / geo access policies | 5 |

## Phase 8 — Production hardening

| Feature | Status |
|---|---|
| Observability (metrics, logs, alerts), log rotation, retention | 5 |
| Backups and restore tests | 5 |
| SBOM | 5 (`sbom/` empty) |
| CI (build, tests, licence gate, vulnerability scan) | 5 |

## Phase 9 — Multi-tenant readiness

| Feature | Status |
|---|---|
| Organizations, isolation (RLS), per-org roles, policies and audit | 4 (ADR-0006, schema doc) |

## Summary

Status 1 (implemented and tested) appears only in Phase 0 PoC validation and the CRS core attack classes. Every Phase 1–9 product feature is status 4 (design) or 5 (absent).

The project is a validated Phase 0 PoC plus design documents. **No product component exists yet.** Phase 0 cannot close until ADR-0002 is decided, and that decision depends on solving or bounding the JSON inspection cost.
