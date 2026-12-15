# Phase 6 evidence — Continuous learning (2026-12-15)

Criteria: `docs/phase6/acceptance-criteria.md`. Design: ADR-0013 (refines ADR-0007).

| File | What it shows |
|---|---|
| `e2e.txt` | `tests/phase6/e2e.py` on `DAVIEL-waf-bench`, against the Phase 6 stack (upgraded in place from Phase 5) with the real CRS 4.25.2 and RE2. **39/39 PASS, first run.** See the steps below. |
| `integration-tests.txt` | `tests/phase2/db-test.sh` (PostgreSQL 17, production grants, migrations up/down/up): controlplane and learning packages pass with `-race`. **38 tests PASS, 0 skipped.** See the tests below. |
| `unit-tests.txt` | `go test -race` of `dataplane/rulelint`, `publish`, `sitecfg`, `learning/analyze` and `learning/replay`: **23 PASS.** |

**`e2e.txt` steps:**
1. **Traffic.** Six forum comments quoting config files (`.bashrc`, `/etc/hosts`) are refused by CRS 930120 alone on the blocking site. A UNION injection campaign comes from four addresses on the detection-mode site.
2. **Analysis.** It is queued from the dashboard and proposes 2 candidates.
3. **Replay with the real CRS:**
   - the exclusion unblocks 6/6 observed comments, with 0 of 27 blocked corpus attacks lost at that target;
   - the virtual patch matches 4/4 observed attacks and 0/40 legitimate corpus requests.
4. **Reproducibility.** `waf-learn replay` reproduces both candidates' stored metrics from the database, twice each.
5. **Negative tests:**
   - the learning container has only its database secret and the `ctrl` network;
   - `waf_learning` cannot write a rule version or approve;
   - proposed candidates are not in the bundle, and the comment is still refused;
   - one of two approvals is not enough;
   - the same person cannot approve twice.
6. **Approval and live effect.** Two people approve, and the rule ships before CRS in the next bundle. The comment and a new one of the same kind are served. The same text in another argument, on another path, and path traversal in the excluded argument are still refused.
7. **Virtual patch live.** After approval and publication, the live WAF records its rule id on 3 new requests. Three false-positive reports lead the monitor to retire it automatically. A new bundle without the patch is applied, and the rollback is audited as a system action.
8. **Manual rollback.** The comment is refused again. The audit chain verifies.

**Tests in `integration-tests.txt`:**
- **`TestLearningApprovalWorkflow`:**
  - two-person rule;
  - analyst denied;
  - versions 1→2;
  - rollback to v1 and then to none;
  - a policy-violating candidate refused at approval;
  - a policy-violating version refused at bundle build;
  - automatic rollback after 3 reports.
- **`TestLearningRolePrivileges`:** 13 denied operations.
- **`TestPipelineProposesAndReproduces`:**
  - two runs give the same candidates and digests;
  - stored metrics are reproduced from the database;
  - the engine cannot approve or reopen a candidate, or change the tests of a decided one.
- **`TestRBACMatrix`:** includes the learning routes.

## Notes

- **Stand-in CRS in integration.** The integration and unit replays use a two-rule stand-in for CRS: CI has no lab, and it keeps the tests fast. The real CRS is exercised only by the lab run (`e2e.txt`) and by `waf-learn replay` there.
- **Measured cost is not compared.** The replay records a measured cost (µs per request) next to the counts. It varies between runs, so the reproducibility check excludes it.
- **Defect found by the integration test.** Two publications in the same second collided on the bundle version ("file exists"); the defect has existed since Phase 3. Fixed before the recorded runs.
- **Lab upgrade from Phase 5.**
  - `deploy/scripts/upgrade-roles.sh --lab` created `waf_learning`.
  - `migrate` applied `000004_learning`.
  - The lab-only Pebble CA files had to be copied from the Phase 5 directory: they are not in the repository, and Docker had created empty directories in their place, so the API did not start until they were restored.
- **Dashboard.** The Learning page and the false-positive button build and type-check (CI). They were not walked through in a browser this phase. Every action they call is exercised through the API by `e2e.txt`.
- Lab addresses come from DHCP; nothing in the evidence depends on them.
