# Phase 9 — Commercial readiness: acceptance criteria

Roadmap scope (doc 11): tenant isolation validation, organization management, delegated administration, multi-node agents, usage metering. Required evidence:
- a cross-tenant negative test suite;
- two-node configuration sync.

Design: ADR-0015. Evidence: `docs/evidence/phase-9/2026-12-16/`: `db-test.log` (integration), `unit-tests.txt`, `e2e.txt` (lab, 46/46, two nodes), `regression-phase7-e2e.txt` (51/51), `lab-stack.txt`.

| ID | Criterion | Evidence | Status |
|----|-----------|----------|--------|
| P9-01 | **Cross-tenant negative suite** (database integration, real PostgreSQL with forced RLS):<br>• organization B reads none of A's sites, events, intel entries or lookups, candidates, rules, response actions, usage, users, audit or overview;<br>• B changes none of A's objects by name or id (site update/delete, intel entry removal, candidate decision, response revocation, false-positive report, user update), and they stay unchanged;<br>• B cannot claim A's hostname;<br>• platform routes refuse B (403); the platform role is refused outside the provider by the API (400) and by the database (trigger); the platform role reads no tenant content;<br>• the schema owner stays isolated outside the definer functions | `controlplane/api` `TestCrossTenantNegativeSuite`, `TestTenantIsolation`, `ingest` `TestIngestIdempotentAndIsolated`; `db-test.log` (45 tests, migrations up/down/up); lab `e2e.txt` (customer and provider see neither each other's sites, events nor intel entries; customer cannot claim the provider's hostname) | ☑ |
| P9-02 | **Publication per organization:** A's publication never ships B's never-published site, B's unpublished draft, or B's generated rule approved after B's last publication; B's publication ships them; later publications by A keep them | `TestCrossTenantNegativeSuite` §4; lab `e2e.txt` | ☑ |
| P9-03 | **Intel per organization:** A's manual block is scoped to A in the signed snapshot (`org`), blocks A's sites and not B's; feeds stay global and only the platform role manages sources | `TestCrossTenantNegativeSuite` §5, `TestIntelSnapshotCorroborationExpiryAndAudit`, `dataplane/intel` `TestOrganizationScope`; lab `e2e.txt` (the customer's blocked address refused on its site, served on the provider's) | ☑ |
| P9-04 | **Organization management and delegated administration:** the platform creates an organization and its first administrator (temporary password, MFA at first sign-in); that administrator manages its own users and cannot grant the platform role; suspension ends sessions, blocks sign-in and removes the sites from the nodes at the next publication; reactivation restores them; the provider cannot be suspended; every platform action is audited | `TestCrossTenantNegativeSuite` §6; lab `e2e.txt` | ☑ |
| P9-05 | **Two-node configuration sync:** a second node (own compose project, pull mode, own token) applies the same signed bundle as the first, serves the same traffic and blocks the same attacks; a new publication reaches both nodes; unknown or disabled tokens are refused; hostile archives (path traversal, symlinks, absolute paths) are refused | lab `e2e.txt`; `dataplane/agent` `TestPullModeFetchesOnlyWhatIsNew`, `TestExtractRefusesUnsafeEntries`; `TestCrossTenantNegativeSuite` §7; lab: node 2 applied the same version as node 1, served and blocked the same requests, and a new publication reached both nodes in 3 s | ☑ |
| P9-06 | **Usage metering:** every inspected request counted per site and minute by the proxy, stored once by the ingestor (idempotent), visible to the organization per day and site and to the platform as per-organization totals | `wafbehavior` `TestUsageMetering`, `ingest` (idempotent records); lab `e2e.txt`: 20 test requests through both nodes, 31 counted for the site (the count also includes the agents' probes and the earlier requests of the run), the same total in the platform view | ☑ |
| P9-07 | **No regression:** earlier phases' integration tests pass on the new schema; the Phase 7 lab test passes on the Phase 9 images | `db-test.log`; `unit-tests.txt`; `regression-phase7-e2e.txt` (51/51) | ☑ |
| P9-08 | CI green on the phase's commit | CI run | PENDING |

## Defects and issues found while building and testing Phase 9 (fixed unless stated)

| Defect | Found by | Fix |
|---|---|---|
| `GET /api/intel/entries` listed every organization's manual entries, and `DELETE /api/intel/entries/{id}` removed another organization's entry (L-032 in practice) | Phase 9 review | Indicators carry `org_id` with forced RLS; entries are read and removed in organization-scoped transactions |
| Owner read policies added for the platform functions (`USING (true)`) also let the schema owner read every organization's events outside them | Existing ingest isolation test | Owner policies apply only while a definer function sets `waf.definer` |
| After that fix, `node_generated_rules` no longer saw other organizations' last publication, so their approved rules would have been held back | New test (B's approved rule, then A's and B's publications) | The function reads publications in definer context too |
| The first migration draft set `waf.definer` with a function `SET` clause, which PostgreSQL refuses to non-superusers | Migration up/down/up in the database test | The functions set it with `set_config` for their own duration |
| Node validation skipped any site with the name being replaced, whatever its organization | Phase 9 review | Only the caller's own site is skipped; updating a site of another organization answers 404 before validation (`TestTenantIsolation`) |
| The lab test assumed the compose project from the directory name | First lab run | Run with `COMPOSE_PROJECT_NAME=wafteledata` (documented in the test) |
| Usage flush could send on a closed spool channel after a configuration reload (panic) | `TestUsageMetering` | The spooler stops through a quit channel; its queue is never closed |
