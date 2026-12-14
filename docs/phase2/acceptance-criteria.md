# Phase 2 — Operational WAF: acceptance criteria

Scope (roadmap `docs/phase0/11-roadmap.md`):
- Coraza + CRS with detection/blocking per site and PL per site;
- exclusions;
- event module, spool and ingestor.

Required evidence:
- go-ftw CRS run;
- Juice Shop + attack corpus blocked;
- false-positive baseline on a legitimate corpus;
- benchmarks off / detect / block / PL1–4.

**Result (2026-12-14): all 11 criteria checked. Phase 2 complete — tag `phase-2-complete`.**

Evidence: `docs/evidence/phase-2/2026-12-14/` (lab: Proxmox VMs `DAVIEL-waf-bench` and `DAVIEL-waf-loadgen`; full stack from `deploy/compose.yaml` + lab overlay).

| ID | Criterion | Evidence | Status |
|----|-----------|----------|--------|
| P2-01 | Per-site WAF policy: mode (block/detect/maintenance), PL1–4, body/argument/concurrency limits, allowed methods | `dataplane/sitecfg` tests; `p2-e2e.txt` (PL sweep through signed bundles) | ☑ |
| P2-02 | Narrowly scoped exclusions only (rule + target, or rule [+ target] + path; never a whole rule site-wide, never anomaly evaluation; mandatory note) | `sitecfg` tests (10 unsafe exclusions refused); `p2-e2e.txt`: the PL2 false positive is fixed for `ARGS:q` on `/rest/products/search` only, while SQLi in that parameter and the same rule on other paths are still blocked | ☑ |
| P2-03 | **go-ftw CRS run** on the product proxy image | `ftw-product-r3.txt`: 4,987 tests, 0 failures, 45 ignored (documented). Runs 1/4: harness log-marker race before any test; run 2: one 999999 false-positive test that passes in isolation (TD-15, same as Phase 0) | ☑ |
| P2-04 | **Juice Shop + attack corpus blocked** | `p2-e2e.txt`: 9/9 Juice Shop attacks denied at PL1–PL4 (login SQLi, UNION SQLi, reflected/stored XSS, null-byte, traversal, command injection, Log4Shell, PHP). The login SQLi and the UNION injection reach the database without the WAF (proof the corpus is real). Own JSON corpus via the product: 40/40 (`p2-corpus.*`) | ☑ |
| P2-05 | **False-positive baseline on a legitimate corpus** | `pl-sweep.csv`: 15 legitimate Juice Shop requests: PL1 0, PL2 2, PL3 2, PL4 8 blocked | ☑ |
| P2-06 | Security events: structured, attributed to site and host, categorized, **redacted at the source** | `wafevents` tests (`-race`); `p2-e2e.txt`: secret in a query parameter, `Authorization` and `Cookie` never stored; site/host/category recorded | ☑ |
| P2-07 | Spool and ingestor per ADR-0005; data plane independent of the control plane | `p2-e2e.txt`: with PostgreSQL and the ingestor stopped, attacks still blocked, legitimate traffic served, proxy healthy, events spooled and delivered after recovery, spool drained | ☑ |
| P2-08 | Event store: migrations, partitions, RLS forced, insert-only ingestor role, idempotent ingestion | `tests/phase2/db-test.sh` (migrations up/down/up; idempotence; cross-organization isolation; insert-only role) | ☑ |
| P2-09 | **Benchmarks off / detect / block / PL1–4** | `bench-pl1-4.csv` (same harness and lab as Phase 0; adopted engine) | ☑ see results section |
| P2-10 | No regression of Phase 1 | `p2-regress-client.txt` 18/18, `p2-regress-host.txt` 22/22 (backup/restore now includes PostgreSQL) | ☑ |
| P2-11 | CI covers the new modules | `.github/workflows/ci.yml`: GitHub Actions run 49373988568 on commit `b3742c5`, all jobs passed (wafevents, controlplane, DB integration with PostgreSQL 17, images, shellcheck). The previous run failed because the DB test could not download Go modules on its internal network; fixed in the script | ☑ |

## Benchmark results (P2-09)

`bench-pl1-4.csv` and `bench-pl1-4-environment.txt`. Same two-VM lab and harness as Phase 0 (`bench-remote.sh`, k6 2.4.0, 30 s per step), adopted engine (RE2 operator, image `waf-poc-coraza-caddy:adopted` built from `poc/coraza-caddy/Dockerfile`, the same engine and modules as the product proxy). The Phase 2 stack was stopped during the run. Shared, overcommitted hypervisor: **indicative** numbers.

| PL | Request | No WAF p50/p95 (1 VU) | Detection p50/p95 | Blocking p50/p95 | Blocking overhead p95 | req/s at 10 VU: no WAF / detect / block | Benign passed (block) |
|---|---|---|---|---|---|---|---|
| 1 | GET | 0.48 / 0.71 ms | 2.78 / 3.49 | 2.84 / 3.47 | +2.8 ms | 9,030 / 1,611 / 1,501 | 100 % |
| 1 | JSON 0.5 KB | 0.54 / 0.85 | 10.51 / 13.24 | 10.73 / 13.49 | +12.6 ms | 5,125 / 339 / 336 | 100 % |
| 2 | GET | 0.55 / 1.37 | 3.95 / 5.05 | 4.05 / 5.50 | +4.1 ms | 7,842 / 907 / 861 | 100 % |
| 2 | JSON 0.5 KB | 0.67 / 1.52 | 15.41 / 18.53 | 15.50 / 19.02 | +17.5 ms | 7,416 / 201 / 213 | 100 % |
| 3 | GET | 0.48 / 0.74 | 4.23 / 5.20 | 4.19 / 4.98 | +4.2 ms | 9,920 / 807 / 834 | 100 % |
| 3 | JSON 0.5 KB | 0.54 / 0.83 | 17.16 / 20.46 | 16.89 / 20.00 | +19.2 ms | 8,663 / 189 / 188 | 100 % |
| 4 | GET | 0.50 / 0.79 | 4.33 / 5.38 | 4.27 / 5.18 | +4.4 ms | 8,975 / 833 / 814 | 100 % |
| 4 | JSON 0.5 KB | 0.54 / 0.80 | 17.63 / 21.16 | 16.87 / 19.81 | +19.0 ms | 8,576 / 185 / 184 | **0 %** (benign JSON blocked at PL4, L-009) |

- Detection and blocking cost the same for benign traffic, as expected: the same rules run.
- PL1 p95 overhead for 0.5 KB JSON is +12.6 ms in this run (+11.0 ms in the Phase 0 engine run). The approved target is ≤ 10 ms on dedicated hardware; it remains open (PERFORMANCE_AUDIT §5, R17).
- PL2–PL4 roughly halve throughput relative to PL1. Raising the PL is a per-site decision after tuning in detection mode.

## Defects found by the Phase 2 acceptance runs (fixed)

| Defect | Impact | Fix |
|---|---|---|
| Typed-nil message data from Coraza made the event writer panic (found by unit tests) | Panic on the request path (logging phase) | Nil check plus `recover` in the writer (event dropped and counted, never a panic) |
| NUL byte in an attack payload (`%2500`) → PostgreSQL refused the event → ingestor retried the same file forever | **Any attacker could stall event ingestion** | Sanitization in the writer and the ingestor; event-by-event fallback with quarantine on data errors (S-16) |
| PUT review blocked at PL1 by CRS 911100 (method not allowed) | False positive for REST APIs | Per-site `allowed_methods` (CRS `tx.allowed_methods`), a closed list without TRACE/CONNECT |
| Test-side issues (UNION exploit column count in Juice Shop v20, tooling absent from distroless images) | — | Test adjusted (SQL error accepted as proof the injection reaches the DB) |
