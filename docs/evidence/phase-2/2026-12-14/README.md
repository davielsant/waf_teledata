# Phase 2 evidence — 2026-12-14

Lab: WAF `DAVIEL-waf-bench` (172.30.36.110), client and load generator `DAVIEL-waf-loadgen` (172.30.36.96). The full stack runs from `deploy/compose.yaml` plus `deploy/lab/compose.lab.yaml`:
- waf-proxy and waf-agent;
- PostgreSQL 17, migrate and ingestor;
- lab origins, OWASP Juice Shop v20.5.0, and Pebble.

| File | Content |
|---|---|
| `p2-e2e.txt` | `tests/phase2/e2e.sh`, **17/17**: Juice Shop exploits proven against the bare origin and blocked through the WAF; PL1–4 sweep; scoped exclusion; events stored, attributed and redacted; control plane down → protection unaffected, events delivered after recovery |
| `pl-sweep.csv` | False-positive baseline and attack detection per paranoia level (15 legitimate, 9 attack requests) |
| `ftw-product-r1..r4.txt` | go-ftw against the product proxy image. **r3: 4,987 tests, 0 failures.** r1/r4 stopped at the harness log-marker race before any test, r2 had one 999999 test that passes in isolation (TD-15) |
| `p2-corpus.jsonl`, `p2-corpus.err` | Own JSON corpus through the product (`shop.lab.test`, HTTPS): **40/40** |
| `db-test.txt`, `db-test-first-run.txt` | `tests/phase2/db-test.sh`: migrations up/down/up, idempotent ingestion, RLS cross-organization isolation, insert-only role, NUL sanitization |
| `bench-pl1-4.csv`, `bench-pl1-4-environment.txt` | Off / detect / block × PL1–4 × GET / 0.5 KB JSON × 1 / 10 VU |
| `p2-regress-client.txt`, `p2-regress-host.txt` | Phase 1 suites on the Phase 2 stack: 18/18 and 22/22 (backup/restore including PostgreSQL) |
| `controlplane-go-modules-licenses.csv` | Licences of the control-plane Go modules (all permissive) |

The first full run of `e2e.sh` (12/17) found two real defects, both fixed before the final run:
- **The NUL-byte ingestion stall** (S-16).
- **The PUT false positive** (CRS 911100), fixed with per-site `allowed_methods`.

Details are in `docs/phase2/acceptance-criteria.md`.
