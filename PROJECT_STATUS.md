# PROJECT_STATUS — resume point

Last updated: 2026-12-14. Current phase: **Phase 0 — technical work complete, organizational sign-offs pending**. Phase 1 must not start until `docs/phase0/12-phase0-acceptance-criteria.md` is fully checked (CLAUDE.md).

## Last completed work (JSON performance and engine decision)

- Engine decided: **Caddy + coraza-caddy + Coraza v3.8.1 + CRS 4.25.2 with an own native RE2 `@rx` operator** and explicit per-site inspection limits (ADR-0002 accepted (engineering), ADR-0008).
- Measured improvement over the baseline: 0.5 KB JSON p50 overhead +15.7 → +9.6 ms; 16.5 KB long field +187 → +18 ms; 904 fields +404 → +270 ms. ModSecurity v3 with the same CRS is 3–5× slower (`docs/audit/PERFORMANCE_AUDIT.md` §7–9).
- No lost detections: go-ftw 4,987 / 0 failures (3 full runs of the adopted operator); own JSON corpus 40/40 with identical verdicts to the Go engine.
- Bypass found and fixed: JSON declared as a form (content-type confusion) passed CRS in Coraza and ModSecurity; own rule 100100 rejects it (S-14).
- DoS controls: `inspect_limit` module (per-site concurrency, 503 + log), 1 MB body limit, read timeouts; DoS test 0 leaks.
- Reference tag of the pre-optimisation PoC: `phase0-poc-baseline`.

## Where things are

| Item | Location |
|---|---|
| Candidate image | `poc/coraza-caddy/Dockerfile.rx` (`RX_BUILD=cgo`), config `Caddyfile.rx`, engine `WAF_RX_ENGINE=re2` |
| Reference image (Go engine) | `poc/coraza-caddy/Dockerfile` + `Caddyfile` (now with rule 100100) |
| Own code | `poc/coraza-caddy/rxengine/`, `poc/coraza-caddy/inspectlimit/`, `poc/coraza-caddy/teledata-rules.conf` |
| Tests | `tests/json-corpus/` (40 cases), `tests/dos/inspect-limit.sh`, go-ftw `poc/coraza-caddy/ftw/` (`FTW_IMAGE`, `WAF_RX_ENGINE`) |
| Benchmarks | `poc/coraza-profile/run-ab.sh` (in-process A/B), `poc/coraza-caddy/bench-remote.sh`, `poc/modsecurity/bench-modsec.sh`, `poc/modsecurity/compare.py` |
| Evidence | `docs/evidence/phase-0/json-engine/2026-12-14/`, `docs/evidence/phase-0/profiling/2026-12-14/` |

## Tests run (2026-12-14) — all on the lab bench VM

| Test | Result |
|---|---|
| `rxengine` unit + differential tests, cgo, `-race` | pass |
| `inspectlimit` unit tests, `-race` | pass |
| Coraza v3.8.1 test suite with the transformation-cache patch (rejected variant) | pass except 2 `auditlog` tests that also fail upstream as root |
| go-ftw full suite: reference, wasilibs cgo, wasilibs WASM, own operator, images with rule 100100 | 0 failures; sporadic single-test log-timing failures on all engines, pass in isolation |
| JSON corpus: reference, own RE2, ModSecurity | 40/40 for the candidate; ModSecurity misses the content-type confusion case (no rule 100100) |
| DoS `inspect-limit.sh` | PASS (0 attacks 2xx, 305 refusals = 305 logged) |
| k6 through the full stack: Coraza Go, Coraza RE2 (wasilibs cgo and own operator), ModSecurity | see PERFORMANCE_AUDIT §7.3 |

## Tests pending

- Dedicated reference hardware (all numbers are from a shared hypervisor).
- PL2–PL4, multipart and malicious-traffic throughput with RE2.
- Slow-loris test of the timeouts.
- Full `test.sh` matrix (h1/h2/h3, 1,000 reloads) on the candidate image `Dockerfile.rx`.

## Waiting on the project owner (blocks the formal Phase 0 close)

1. ~~Per-shape performance targets~~ — **approved 2026-12-14** (`docs/evidence/phase-0/owner-signoff-2026-12-14-performance-targets.md`).
2. Organization reviews P0-01, P0-02, P0-10, answers P0-11.
3. Licence verification at source for the remaining inventory (P0-07; data sources and UI/control-plane stack).
4. Licence for the project's own code (not needed for technical work; the code stays all-rights-reserved until decided).

## Lab

Proxmox VMs `DAVIEL-waf-bench` (172.30.36.110) and `DAVIEL-waf-loadgen` (172.30.36.96), DHCP: check the addresses before use. The `DOCKER-USER` rule limiting port 8080 to the load generator is lost on reboot. Working copies on the bench VM: `~/wt/` (PoC, tests), `~/prof/` (profiling data, CRS copy).

## Next concrete task

Run `poc/coraza-caddy/test.sh` (functional matrix, h1/h2/h3, reload soak) against the candidate image, pin `golang` and `distroless/cc` by digest (L-016), then start the Phase 1 skeleton once the owner signs off: Compose deployment generating per-site Caddy/Coraza config from signed bundles (ADR-0003), with the candidate engine and limits.
