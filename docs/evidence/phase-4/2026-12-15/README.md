# Phase 4 evidence — Threat intelligence (2026-12-15)

Criteria: `docs/phase4/acceptance-criteria.md`. Design: ADR-0011.

| File | What it shows |
|---|---|
| `e2e.txt` | `tests/phase4/e2e.py` on the lab installation (`DAVIEL-waf-bench`), **33/33 PASS**: corroboration on real traffic (one 0.5 source → 200, two → 403), manual block/allow, detection-mode site, intel events in the dashboard, feed **and** control-plane outage with enforcement unaffected, a 2-minute manual block lifted by the data plane while the control plane was stopped (local expiry), worker outage recorded with indicators kept, real Spamhaus DROP and Tor feeds fetched, network/mount isolation of `intel-worker`, audit records and chain verification. |
| `integration-tests.txt` | `tests/phase2/db-test.sh` (PostgreSQL 17, migrations up/down/up, `-race`): API 9/9 (incl. the RBAC matrix with the intel routes and `/me` permissions, and `TestIntelSnapshotCorroborationExpiryAndAudit`), intel 4/4 (corroboration, feed parsing, SSRF refusal, worker outage/removal/privileges), authn 4/4, ingest 3/3. |
| `dataplane-unit-tests.txt` | `go test -race`: snapshot lookup precedence and expiry, agent intel channel (bad signature, tampering, wrong bundle type, downgrade), `sitecfg` intel directive, `waf_intel` (block, monitor, signal once, allow, redaction, corrupt snapshot ignored, local expiry). |
| `upgrade.txt` | In-place upgrade of the Phase 3 lab: `upgrade-roles.sh` created `waf_intel`, migration 000003 applied on the existing database, all services healthy. |
| `screenshots/1-intel-lookup-corroborated-block.jpg` | Dashboard page: applied snapshot = latest snapshot, 1,844 blocking and 1,363 scoring entries from the real feeds, lookup of an address listed by two 0.5 lab feeds → block, manual entries. |

## Notes

- Real feeds fetched by the lab installation on 2026-12-15: Spamhaus DROP v4 1,753 prefixes, v6 90 prefixes, Tor exits 1,362 addresses (one download each; the DROP limit of one per day is respected through `last_attempt_at`).
- The first e2e run reported 30/33: the test checked traffic before the snapshot holding the lab feeds was applied (a race in the test, not in the product). The test now publishes explicitly and waits for that version; the recorded run is the full rerun.
- The walkthrough found that `/api/auth/me` listed a fixed set of permissions, so the UI hid the new page although the API allowed it. Fixed (permissions derive from the RBAC matrix) and covered by `TestRBACMatrix`.
- Lab addresses come from DHCP; nothing in the evidence depends on a fixed address.
