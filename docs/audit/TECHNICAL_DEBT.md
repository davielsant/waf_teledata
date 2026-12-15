# Technical Debt

Date: 2026-12-14. Ordered by impact on closing Phase 0 and starting Phase 1.

| ID | Item | Impact | Location | Fix |
|----|------|--------|----------|-----|
| TD-01 | JSON inspection cost: **reduced** with native RE2 (ADR-0008); fields × rules cost remains (~0.3 ms per field at PL1) | Bounded by per-site limits; sizing must use the measured per-field cost | `docs/audit/PERFORMANCE_AUDIT.md`, ADR-0008 | Re-measure on dedicated hardware; per-client rate limiting (Phase 5); upstream discussion of per-argument evaluation cost |
| TD-02 | ~~Builder and runtime base images pinned by tag only~~ **Fixed 2026-12-14** (digests in `poc/coraza-caddy/Dockerfile`); test-harness images still by tag | Low | test harness Dockerfiles | Pin by digest in Phase 1 CI |
| TD-03 | 10 go-ftw ignores without a reason ("TODO investigate") | Possible hidden detection gaps | `poc/coraza-caddy/ftw/ftw.yml` | Investigate and document each one |
| TD-04 | ~~License inventory only partly verified at source~~ **Done 2026-12-14 (P0-07)**; re-check each component at the version pinned on adoption | Low | `docs/phase0/08-dependency-license-inventory.md`, `docs/audit/LICENSE_AUDIT.md` | Verify every entry, including data sources and embedded WASM components |
| TD-05 | No licence for the project's own code | Cannot be distributed or sold under clear terms | Repository root | Owner decision; proposal in LICENSE_AUDIT §6 |
| TD-06 | No SBOM | Rule 5 cannot be enforced | `sbom/` empty | Syft (Apache-2.0) per image in CI |
| TD-07 | No CI (build, `go test -race`, go-ftw, licence gate, vulnerability and secret scan) | Regressions go unnoticed | no `.github/` | GitHub Actions workflow using only free tooling |
| TD-08 | The PoC Caddyfile duplicates the WAF directives for each site | Does not scale; config drift | `poc/coraza-caddy/Caddyfile` | The product generates per-site config from signed bundles (ADR-0003) |
| TD-09 | `bench-remote.sh` restarts the container per PL, not per row, so memory from heavy rows carries into the next ones | Memory column hard to read | `poc/coraza-caddy/bench-remote.sh` | Restart per site/shape, or record the memory delta |
| TD-10 | ~~Coraza native logs have no hostname~~ **Fixed in Phase 2** (`waf_events`, ADR-0009) | — | — | — |
| TD-11 | All Phase 1–9 directories are empty placeholders | The whole product is still to be built | `controlplane/`, `dataplane/`, `web/`, `learning/`, `db/`, `deploy/`, `tests/` | Roadmap, PROJECT_STATUS.md |
| TD-12 | k6 and the profiling harness run as separate tools; the profiling harness duplicates the k6 body generator | Bodies can diverge | `poc/coraza-profile/main.go`, `k6/baseline.js` | Share a body fixture file once the product test suite exists |
| TD-13 | The RE2 operator is our own port (`rxengine/re2.go`) | Must follow Coraza operator semantics on every upgrade | `poc/coraza-caddy/rxengine` | Keep the differential test; re-run go-ftw on every Coraza/CRS/go-re2 upgrade; switch to an upstream native operator if one appears |
| TD-14 | cgo build: Debian libre2 version tied to the builder image | Reproducibility, CVE tracking of a C++ library | `Dockerfile` | Pin builder by digest, record libre2 version in SBOM, scan with Grype |
| TD-15 | go-ftw harness reports sporadic single failures (different test each run, also with the original engine) caused by log timing | Noise can hide a real regression | `poc/coraza-caddy/ftw` | Run the suite 3× and compare test IDs; investigate log-marker timing in the compose harness |
| TD-16 | coraza-caddy v2.7.0 exists (PoC pins v2.6.2) | Possible fixes not taken | `Dockerfile*` | Review changelog and run the full validation before Phase 1 |
| TD-17 | The Caddy modules exist twice: `poc/coraza-caddy/{rxengine,inspectlimit}` (frozen Phase 0 record) and `dataplane/caddy/` (product) | Fixes must go to `dataplane/` | `dataplane/caddy/` | Remove the PoC copies once Phase 2 no longer needs the PoC harnesses |
| TD-18 | `waf-bundle` lives in the data-plane module and is run by hand | Bundle building belongs to the control plane | `dataplane/cmd/waf-bundle` | **Resolved in Phase 3:** the API builds bundles with the shared `dataplane/publish` package; the CLI stays for scripted installs |
| TD-19 | The event contract is duplicated in `wafevents.Event` and `ingest.Event` | Fields can drift | `dataplane/caddy/wafevents`, `controlplane/ingest` | Shared JSON schema plus a contract test in CI |
| TD-20 | Event partitions are created ahead but never dropped (90-day retention, doc 05 §4) | Disk growth | `security_events` | Retention job in Phase 3/8 |
| TD-21 | **Resolved 2026-12-15.** `wafevents` `TestBlockedEventIsRedacted` failed once on the lab host. In Phase 6 CI, `wafbehavior` `TestBotScoring` failed the same way. The captured message was `TempDir RemoveAll cleanup: directory not empty`. | Spoolers are process-wide goroutines that were never stopped in tests. A late rotation or write raced the removal of the test's temporary directory (test harness only, not the product). | `dataplane/caddy/{wafevents,wafintel,wafbehavior}` tests | Fixed: `wafevents.StopSpoolersUnder` runs as a cleanup before the directory is removed. Verified with 8 separate `-race` runs of `wafbehavior` and 5 runs of `wafevents` and `wafintel` on the lab host. |
