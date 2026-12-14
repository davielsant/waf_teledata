# Phase 3 — Dashboard: acceptance criteria

Roadmap scope:
- AuthN + MFA, RBAC;
- site/policy/rule CRUD;
- overview, event search;
- audit.

Required evidence:
- auth tests;
- CSRF/XSS tests;
- RBAC matrix tests;
- audit hash-chain verification.

Evidence: `docs/evidence/phase-3/2026-12-14/`. Design: ADR-0010.

| ID | Criterion | Evidence | Status |
|----|-----------|----------|--------|
| P3-01 | **Authentication tests**: argon2id, lockout after 5 failures, mandatory TOTP MFA with enrolment, replay refused, token rotation after MFA, idle timeout, logout, generic errors for unknown users/organizations, forced change of temporary passwords | `api_test.go` `TestAuthenticationLockoutMFAAndSessions`, `TestPasswordChangeRequired`; `authn_test.go` (RFC 6238 vectors, replay, AES-GCM binding) — `integration-tests.txt` | ☑ |
| P3-02 | **CSRF tests**: missing/wrong token, cross-site fetch, foreign Origin and same-site sub-domain refused; same-origin with token accepted | `TestCSRFProtection` | ☑ |
| P3-03 | **XSS tests**: script in site names refused; stored attack payloads returned JSON-escaped; strict CSP without inline/eval; UI without inline script; payload rendered as text in the browser | `TestXSSResistanceAndHeaders`; `e2e.txt` (CSP, no inline script); `screenshots/3-event-detail.jpg` (`<script>` shown as text) | ☑ |
| P3-04 | **RBAC matrix tests**: 4 roles × 12 routes, allowed exactly when the role has the permission | `TestRBACMatrix`; `e2e.txt` (viewer on the deployment) | ☑ |
| P3-05 | Tenant isolation through RLS from the session: no cross-organization reads or writes, forged org scope refused, hostname uniqueness node-wide | `TestTenantIsolation` | ☑ |
| P3-06 | **Audit hash chain**: every privileged action recorded; verification passes on an intact chain and detects a modified and a deleted record; the API role cannot delete audit records | `TestAuditChainVerificationDetectsTampering`; `e2e.txt`; `screenshots/5-audit-verified.jpg` | ☑ |
| P3-07 | Site CRUD (mode, PL, TLS, limits, allowed methods, scoped exclusions) validated with the data-plane rules | `upsertSite` + `sitecfg`; `e2e.txt` (3 sites created through the API) | ☑ |
| P3-08 | Publication of signed bundles from the dashboard, applied by the agent; signing key only in the API container | `TestPublishSignedBundle`; `e2e.txt` (published version applied; key not mounted in the data plane) | ☑ |
| P3-09 | Overview and event search on real data | `e2e.txt` (events of real attacks searchable by site + category; overview counts); `screenshots/2-overview.jpg` | ☑ |
| P3-10 | Management isolation: dashboard bound to loopback by default | `e2e.txt` (`127.0.0.1:8443` only) | ☑ |
| P3-11 | Web UI usable in a browser: login, MFA, password change, overview, events, sites, audit | `screenshots/1..5` (in-app browser through an SSH tunnel) | ☑ |
| P3-12 | Licences of new dependencies verified; CI covers API, UI build and the XSS lint | `web-npm-licenses.csv`; `.github/workflows/ci.yml`; CI run 49385034926 green (11/11 jobs, incl. `web` and the API image) on commit 26e2f48 | ☑ |

## Defects found while building and testing Phase 3 (fixed)

| Defect | Found by | Fix |
|---|---|---|
| Failed logins and TOTP failures rolled back with the transaction, so lockout would never trigger | code review before the first run | Failures commit their counter and audit record, then report the refusal |
| Session timestamps from the database clock but checks against the application clock | `TestAuthenticationLockoutMFAAndSessions` | One clock: the application's |
| PostgreSQL service lacked the `waf_api` password secret; roles were not created | lab install | Secret added to the `postgres` service |
| Router pattern conflict (`GET /` vs `/api/`) | API tests | Static handler on `/` with method check |
| Publication failed before the agent created `inbox/` | `TestPublishSignedBundle` | The API creates it |
| Ingestor and agent images missed the new shared packages | lab install | Build contexts and COPY lists fixed |
