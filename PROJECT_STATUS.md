# PROJECT_STATUS — resume point

Last updated: 2026-12-14. **Phases 0–3 complete** (tags `phase-0-complete` … `phase-3-complete`; CI green). **Current phase: Phase 4 — Threat intelligence (not started).**

## Phase 3 outcome (dashboard)

- Management API in Go (`controlplane/api`, `cmd/api`) with the design in ADR-0010:
  - argon2id passwords, mandatory TOTP MFA (single-use codes, secrets sealed with AES-GCM);
  - lockout, rotating sessions, CSRF, strict CSP;
  - RBAC admin/operator/analyst/viewer;
  - RLS session scope per organization;
  - hash-chained audit log with verification.
- Site CRUD validated by `sitecfg`; the API signs and publishes bundles through `dataplane/publish` (TD-18 resolved, L-020 partly). Overview and event search over real events.
- Web UI (`web/`, React 18 + Vite) served by the API on `MGMT_IP` (default loopback), reached through an SSH tunnel.
- Schema: `db/migrations/000002_dashboard` (users, roles, sessions, audit, publications; role `waf_api` without BYPASSRLS).
- Acceptance: `docs/phase3/acceptance-criteria.md` (12/12); evidence `docs/evidence/phase-3/2026-12-14/`:
  - integration tests: api 8/8, authn 4/4, ingest 3/3, all with `-race`;
  - lab e2e 31/31;
  - screenshots and npm licences.

## Residual items

| Item | Tracked | Phase |
|---|---|---|
| 0.5 KB JSON p95 overhead +11 to +13 ms vs approved ≤ 10 ms; 904-field JSON far above | PERFORMANCE_AUDIT §5/§10, R17 | Dedicated hardware, Phase 8 |
| Management over HTTP + SSH tunnel; TOTP only (no WebAuthn); per-instance login limiter; node-wide publication | L-027–L-030 | Phases 8/9 |
| Upgrade from pre-Phase-3 installs needs the `waf_api` role by hand | L-031 | Phase 8 |
| Signing key on the same host (only in the API container) | L-020 | Phase 8/9 |
| No request totals; no interruption status in events | L-023 | Phase 8 |
| Event retention job (drop partitions after 90 days) | TD-20 | Phase 8 |
| Event contract duplicated in data and control plane | TD-19 | — |
| UI for custom/generated rules and threat intel | IMPLEMENTATION_MATRIX | Phases 4 and 6 |
| ACME only tested with Pebble; external origin firewall untested | L-021, L-022 | First production site |
| Category B data sources; licence of own code | LICENSE_AUDIT | Before Phase 4 feeds / before distribution |

## Lab state

The Phase 3 stack runs on `DAVIEL-waf-bench` from `~/p3/deploy` (project `wafteledata`, lab overlay, sites `shop`, `blog`, `juice` published from the dashboard). The dashboard listens on the host's `127.0.0.1:8443` only; use `ssh -N -L 18443:127.0.0.1:8443` to reach it. Ports 80/443/8080 accept only the load generator through non-persistent `DOCKER-USER` rules; re-apply them after a reboot (`docs/evidence/phase-1/2026-12-14/lab-firewall.txt`). Addresses come from DHCP: check them before use.

## Next concrete task (Phase 4 — Threat intelligence)

Roadmap scope (`docs/phase0/11-roadmap.md`): free feeds, IP reputation with expiry, distribution to the data plane without synchronous calls (ADR-0001).

1. Confirm the terms of each category B feed before use (`docs/phase0/08-dependency-license-inventory.md` §3).
2. Start with the `intel-worker` and a reputation table.
3. Distribute reputation in signed bundles, evaluated by `waf_intel`.
4. Add a dashboard view.
