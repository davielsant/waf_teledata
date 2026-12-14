# Project Current State

Date: 2026-12-14. Baseline: commit `8d326cc` (main), plus the profiling harness and audit documents added in this audit.

## 1. What the repository is today

A **Phase 0** repository: complete design documentation, seven ADRs, and one validated proof of concept of the data plane (Caddy + Coraza + OWASP CRS). There is **no product code**: no control plane, no UI, no database, no learning engine, no deployment. Every product directory holds only `.gitkeep`.

| Area | Real state | Detail |
|---|---|---|
| Data-plane PoC | Works and tested | `poc/coraza-caddy/`: PL1–PL4, detect/block sites, h1/h2/h3, 1,000 reloads, go-ftw 4,987/0 failures; same results on Ubuntu 24.04 |
| Performance | **Not acceptable for JSON APIs** | +17 ms p95 (0.5 KB JSON) to +460 ms (12.6 KB / 904 fields) at PL1; ~230 req/s on 4 vCPU for small JSON (shared hypervisor). Root cause located 2026-12-14 (PERFORMANCE_AUDIT) |
| Design | Drafted, not reviewed by the organization | `docs/phase0/01–13`, `docs/adr/0001–0007` |
| Licences | Partly verified | 164 Go modules in the PoC binary verified permissive; data sources and UI/control-plane stack not verified (LICENSE_AUDIT) |
| Own-code licence | None | Owner decision pending (LICENSE_AUDIT §6) |
| CI / SBOM | None | TECHNICAL_DEBT TD-06, TD-07 |
| Lab | Available | Two Ubuntu VMs on Proxmox (shared, overcommitted: indicative numbers only) |

## 2. Commitments in README and docs vs reality

| Commitment (README / roadmap) | Reality |
|---|---|
| "Fase 0 casi terminada" | Open items: ADR-0002 decision (blocked by performance), P0-01/02 reviews, P0-07 licences, P0-11 organization answers, reference hardware |
| ADR-0002 criterion 6 (p95 overhead < 10 ms ≤ 16 KB) | Not met for JSON on any environment measured |
| Phases 1–9 | Not started (design only), as the README states |
| "Categorías de ataque que puede frenar" | Accurate: core classes tested by our corpus; others verified only by go-ftw, and the README says so |

The README does not overstate the state of the project. This audit found no feature claimed as implemented that is not.

## 3. Critical problems

1. **JSON inspection cost** (S-01, R17, TD-01). It is both a performance blocker and a DoS vector. Root cause: Go `regexp` NFA evaluation of large CRS PL1 patterns, repeated for every JSON field. No single rule dominates, and RE2 (coraza-wasilibs) fixes long values (×6) but not many short fields (×0.9–1.2).
2. **No own-code licence** (TD-05): the product cannot be distributed or sold under clear terms yet.
3. **Data-source licences unverified** (geo/ASN, threat feeds, map tiles). Phases 3–4 depend on them.
4. **No CI/SBOM**, so rules 1, 5 and the race-test convention cannot be enforced automatically.

## 4. Execution order

1. Finish the performance investigation (Phase 0): go-ftw with wasilibs; a hybrid regex-engine operator prototype; NGINX + ModSecurity v3 with the same harness; per-site limits design; then the ADR-0002 decision.
2. Verify licences at the source for the Phase 1–4 stack and data sources (P0-07).
3. Owner decisions: own-code licence, performance targets (PERFORMANCE_AUDIT §5), organization reviews (P0-01/02/11).
4. CI + SBOM skeleton (needed before product code).
5. Phase 1: installable reverse proxy (Compose, per-site config generation, TLS, health checks, backup/restore), then Phases 2–9 per `docs/phase0/11-roadmap.md`.

Ongoing status and the next concrete task: `PROJECT_STATUS.md` (repository root).
