# Technical Debt

Date: 2026-12-14. Ordered by impact on closing Phase 0 and starting Phase 1.

| ID | Item | Impact | Location | Fix |
|----|------|--------|----------|-----|
| TD-01 | JSON inspection cost: root cause located (Go `regexp` NFA in large CRS patterns × number of fields), not solved | Blocks ADR-0002 and sizing | `docs/audit/PERFORMANCE_AUDIT.md` | Hybrid regex engine prototype + go-ftw; ModSecurity v3 comparison; per-site limits |
| TD-02 | Builder and runtime base images pinned by tag only | Non-reproducible builds | `poc/coraza-caddy/Dockerfile` | Pin by digest (L-016) |
| TD-03 | 10 go-ftw ignores without a reason ("TODO investigate") | Possible hidden detection gaps | `poc/coraza-caddy/ftw/ftw.yml` | Investigate and document each one |
| TD-04 | License inventory only partly verified at source | Blocks P0-07 and commercial distribution | `docs/phase0/08-dependency-license-inventory.md`, `docs/audit/LICENSE_AUDIT.md` | Verify every entry, including data sources and embedded WASM components |
| TD-05 | No licence for the project's own code | Cannot be distributed or sold under clear terms | Repository root | Owner decision; proposal in LICENSE_AUDIT §6 |
| TD-06 | No SBOM | Rule 5 cannot be enforced | `sbom/` empty | Syft (Apache-2.0) per image in CI |
| TD-07 | No CI (build, `go test -race`, go-ftw, licence gate, vulnerability and secret scan) | Regressions go unnoticed | no `.github/` | GitHub Actions workflow using only free tooling |
| TD-08 | The PoC Caddyfile duplicates the WAF directives for each site | Does not scale; config drift | `poc/coraza-caddy/Caddyfile` | The product generates per-site config from signed bundles (ADR-0003) |
| TD-09 | `bench-remote.sh` restarts the container per PL, not per row, so memory from heavy rows carries into the next ones | Memory column hard to read | `poc/coraza-caddy/bench-remote.sh` | Restart per site/shape, or record the memory delta |
| TD-10 | Coraza native logs have no hostname | Site attribution of events | L-010 | `waf_events` module (ADR-0005) |
| TD-11 | All Phase 1–9 directories are empty placeholders | The whole product is still to be built | `controlplane/`, `dataplane/`, `web/`, `learning/`, `db/`, `deploy/`, `tests/` | Roadmap, PROJECT_STATUS.md |
| TD-12 | k6 and the profiling harness run as separate tools; the profiling harness duplicates the k6 body generator | Bodies can diverge | `poc/coraza-profile/main.go`, `k6/baseline.js` | Share a body fixture file once the product test suite exists |
