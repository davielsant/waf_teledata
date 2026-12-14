# PROJECT_STATUS — resume point

Last updated: 2026-12-14. **Phases 0, 1 and 2 complete** (tags `phase-0-complete`, `phase-1-complete`, `phase-2-complete` once CI is green). **Current phase: Phase 3 — Dashboard (not started).**

## Phase 2 outcome (operational WAF)

- Per-site WAF policy in signed bundles (`dataplane/sitecfg`): mode, PL1–4, limits, `allowed_methods`, and narrowly scoped CRS exclusions (validated; never whole rules site-wide).
- Security events (ADR-0009):
  - `dataplane/caddy/wafevents` (Coraza audit-log writer, redaction at the source, NUL/UTF-8 sanitization, non-blocking spool);
  - `controlplane/ingest` + `cmd/ingestor` (idempotent, RLS per organization, quarantine of refused events);
  - `db/migrations/000001` (organizations, sites, `security_events` partitioned by day, RLS forced, insert-only `waf_ingestor`).
- Deployment: PostgreSQL 17, migrate and ingestor on an internal `ctrl` network. Backup/restore now includes a PostgreSQL dump.
- Lab: OWASP Juice Shop as a test origin.
- Acceptance: `docs/phase2/acceptance-criteria.md`; evidence `docs/evidence/phase-2/2026-12-14/`.
  - e2e 17/17; go-ftw 4,987/0 on the product image; JSON corpus 40/40; DB test; PL1–4 benchmark.
  - Phase 1 regression 18/18 + 22/22.
- Defects found and fixed: NUL-byte ingestion stall (S-16, was attacker-triggerable), panic on typed-nil in the writer (S-17), PUT false positive (allowed methods).

## Residual items

| Item | Tracked | Phase |
|---|---|---|
| 0.5 KB JSON p95 overhead +11 to +13 ms vs approved ≤ 10 ms; 904-field JSON far above | PERFORMANCE_AUDIT §5/§10, R17 | Dedicated hardware, Phase 8 |
| No request totals (only relevant transactions become events); no interruption status in events | L-023 | Phase 3/8 counters |
| Event retention job (drop partitions after 90 days) | TD-20 | Phase 3/8 |
| Event contract duplicated in data and control plane | TD-19 | Phase 3 |
| go-ftw harness log-timing flakiness | TD-15 | — |
| Signing key on the WAF host in the lab | L-020 | Phase 3 (API signs bundles) |
| ACME only tested with Pebble; external origin firewall untested | L-021, L-022 | First production site |
| Category B data sources; licence of own code | LICENSE_AUDIT | Before Phases 3–4 / before distribution |

## Lab state

The Phase 2 stack runs on `DAVIEL-waf-bench` from `~/p2/deploy` (project `wafteledata`, lab overlay, sites `shop`, `blog`, `juice`). Ports 80/443/8080 accept only the load generator through non-persistent `DOCKER-USER` rules; re-apply them after a reboot (`docs/evidence/phase-1/2026-12-14/lab-firewall.txt`). Addresses come from DHCP: check them before use.

## Next concrete task (Phase 3 — Dashboard)

Roadmap scope:
- authentication with MFA, RBAC;
- site/policy/rule CRUD that produces signed bundles (replacing the hand-run `waf-bundle`);
- overview and event search over `security_events`;
- audit log with hash chain.

Acceptance evidence required: auth tests, CSRF/XSS tests, RBAC matrix tests, audit hash-chain verification.

Start with the Go API (`controlplane/`):
1. sessions with argon2id + TOTP;
2. an organization-scoped RLS session (`app.org_id`);
3. read-only event search;
4. site CRUD that builds bundles server-side with a key the API holds, closing L-020.
