# Phase 3 evidence — Dashboard (2026-12-14)

Criteria: `docs/phase3/acceptance-criteria.md`. Design: ADR-0010.

| File | What it shows |
|---|---|
| `integration-tests.txt` | `go test -race` against PostgreSQL 17 with the real migrations and roles:<br>• API 8/8: authentication, lockout, MFA, sessions, forced password change, CSRF, RBAC matrix, tenant isolation, audit tampering, XSS/headers, signed publication;<br>• authn 4/4;<br>• ingest 3/3. |
| `e2e.txt` | `tests/phase3/e2e.py` on the lab installation (`DAVIEL-waf-bench`, Docker Compose, lab overlay), **31/31 PASS**:<br>• first administrator from the CLI, MFA enrolment and forced password change;<br>• 3 sites created through the API, a signed bundle published from the dashboard and applied by the agent;<br>• real SQLi/XSS blocked by the WAF and found in event search and the overview;<br>• viewer restrictions;<br>• audit records and chain verification;<br>• CSP and headers;<br>• signing key absent from the data-plane containers, dashboard bound to loopback. |
| `screenshots/1-mfa-required.jpg` | First sign-in: mandatory TOTP enrolment |
| `screenshots/2-overview.jpg` | Overview with real event counts, categories, sites and top sources |
| `screenshots/3-event-detail.jpg` | Event detail: matched rules, redacted request; an attack payload shown as text |
| `screenshots/4-sites.jpg` | Site list with mode, PL and publication |
| `screenshots/5-audit-verified.jpg` | Audit log, "Chain intact: 17 records verified" |
| `web-npm-licenses.csv` | Licence of every npm package in `web/package-lock.json` (114; 5 shipped, all MIT) |

## How it was produced

- **Integration tests:** `bash tests/phase2/db-test.sh` (PostgreSQL 17 container on an internal network; runs the migrations, then the `controlplane` tests with `-race`).
- **Lab e2e:** on the WAF host, in `deploy/`, after `bash scripts/install.sh --lab`: `python3 ../tests/phase3/e2e.py`.
- **Screenshots:** the Claude desktop app's built-in browser through an SSH tunnel (`127.0.0.1:18443` → host `127.0.0.1:8443`), signed in as an administrator created through the dashboard, after password, TOTP enrolment and password change.

The lab addresses come from DHCP; nothing in the evidence depends on a fixed address.

No figures in this evidence are estimates. Counts in the screenshots are the events produced by the e2e run and the manual walkthrough.
