# Phase 10 — Stage 5: continuous learning

CI of the stage 5 commit (41773c0): green, run 51162720605.

Stage 5 covers L-038, L-040, L-041 and L-042. Design: ADR-0019. Evidence: `docs/evidence/phase-10/stage-5/2026-12-22/`.

**Status labels:** RESUELTA, PARCIALMENTE RESUELTA, MITIGADA, NO RESUELTA, EXTERNA, NO APLICABLE.

**Tests:** lab e2e stage 5 **38/38**; Phase 6 regression 39/39; DB integration 55 tests (migration 000010 up/down/up); gofmt, vet and `go test -race` in every Go module.

## Audit of the initial state

| Item | Found in the code |
|---|---|
| Approval | `handleCandidateDecision` created an `approved` rule version, shipped and enforced by the next publication. No intermediate stage. |
| False-positive evaluation | Replay against a 40-value corpus and the cluster's own events (`learning/replay`). After deployment only operator reports (`false_positive_reports`) fed back, and only for virtual patches. |
| Clustering | `analyze.Analyze`: an event with two or more CRS detection rules, or an anomaly score of 10 or more, made its source "flagged" and the event attack-like, so a multi-rule false positive could never be proposed. Thresholds were fields of `analyze.Config` with fixed defaults; `waf-learn` set none. |
| Exclusion after deployment | `MonitorRules` handled only virtual patches (`WHERE r.kind = 'virtual-patch'`). An exclusion stayed until someone rolled it back. |
| Patch placement | `publish.SiteRuleFiles` wrote patches to `after-crs.conf`. On a blocking site CRS's 949110 refused first, so the patch's own match left no event, and the report-based rollback could never see it. |
| Linter | Exclusions: exactly one `ctl`. No log-only form of a patch. |

## Per limitation

### L-038 — False-positive evaluation without real traffic; no shadow stage

| | |
|---|---|
| Previous state | Corpus + recorded events; approval enforced at once |
| Technical cause | Allowed traffic is never stored (CLAUDE.md rule 10), and nothing ran a rule on live traffic without enforcing it |
| Solution | **Shadow stage** (ADR-0019 §1): with `shadow_stage` (default on) an approved version is `mode = shadow`. A shadowed virtual patch ships in its log-only form: `pass,log`, `ctl:auditEngine=On` on the chained rule, so every match becomes an event while the request goes on. A shadowed exclusion is not loaded. **Observation** from real events since the version was created: for a patch, matches, sources, matches nothing else refused (what it would add) and how many came from sources not flagged elsewhere (possible false positives); for an exclusion, matches of the removed rules on the target, requests it would unblock, and attack-like requests at the target. **Promotion** is a human action (`POST /api/learning/rules/{id}/promote`, publish permission, reason, audit record with the shadow figures, published at once). An approver may skip shadow for a virtual patch (`skip_shadow`, audited), never for an exclusion. Dashboard: "Observed in traffic" column and Promote button |
| Files | `dataplane/rulelint/rulelint.go` (+ new test), `dataplane/publish/publish.go` (+ test), `controlplane/api/{shadow.go,learning.go,handlers.go,server.go}` (+ `learning_test.go`), `db/migrations/000010_learning_shadow.*`, `web/src/pages/Learning.tsx` |
| Migrations | 000010 (`rule_versions.mode`, `enforced_at`, `promoted_by`; settings; `node_generated_rules()` returns the mode) |
| Tests | **Unit:** shadow form of a patch (pass, log, audit ctl, no deny, own policy; audit ctl refused in an enforcing patch); shadow exclusion not loaded, shadow patch loaded log-only, unknown mode refused. **DB:** approval → shadow; bundle without the exclusion; figures from events (3 matches, 3 unblocked, out-of-scope event ignored); patch figures (3 matches, 2 added, 1 from an unflagged source); promotion (analyst 403, no reason 400, enforced, published, audited, second promotion 409); `skip_shadow` refused for an exclusion, honoured for a patch. **Lab:** see below |
| Results | No generated rule changes what a site serves before a person has seen what it does to real traffic (unless an approver deliberately skips shadow for a patch) |
| Residual risk | Shadow figures cover only requests that produce events: a shadowed exclusion is judged by the requests CRS refuses, not by the allowed traffic it never sees (by design, rule 10). The length of the shadow period is a human decision. Figures read at most 5,000 events per rule (marked when truncated). A new version of a rule replaces the previous one during its shadow stage |
| Final state | **PARCIALMENTE RESUELTA** |

### L-040 — Single-rule exclusions only; fixed thresholds

| | |
|---|---|
| Previous state | Multi-rule false positives classed as attacks; thresholds 5/3/10 % fixed |
| Technical cause | The classification could not tell a multi-rule false positive from an attack; no setting reached `analyze.Config` |
| Solution | **Thresholds** per organization (`learning_settings.min_sources`, `min_values`, `max_flagged_pct`) and per site (`learning_site_thresholds`, overriding), loaded by the engine for every job; API and dashboard to edit them (unknown sites and out-of-range values refused). **Multi-rule false positives** (ADR-0019 §4): when every detection rule of a request (2-3) matched the same target and an operator reported at least one event of that cluster as a false positive, the cluster may become one exclusion removing those rules from that target only. Events of such a reported cluster no longer flag their sources, and never feed virtual patches. The linter allows 1-3 `ruleRemoveTargetById` in one exclusion, all on one target, all different |
| Files | `learning/analyze/{analyze.go,seclang.go,analyze_test.go}`, `learning/engine/engine.go`, `dataplane/rulelint/rulelint.go`, `controlplane/api/learning.go`, migration 000010, `web/src/pages/Learning.tsx` |
| Migrations | 000010 (`learning_site_thresholds`, settings columns; `waf_learning` reads them) |
| Tests | **Unit:** organization threshold 7 refuses six sources, site override 6 accepts, site minimum values, another site's override ignored; two-rule cluster: no exclusion without a report, one exclusion of both rules with a report, no virtual patch from the reported events, distinct fingerprint, samples rebuilt; rules on different targets never merged; linter: two rules on one target accepted, other target, same rule twice, four rules and an audit ctl refused. **DB:** settings validation and storage. **Lab:** see below |
| Results | Operators tune the engine per site; a false positive tripping two rules on one field can be fixed with one report |
| Residual risk | Multi-rule false positives need an operator report (no automatic way to tell them from an attack). More than three rules, or rules on different targets, are still not proposed. The thresholds remain the only defence against a poisoned benign-looking cluster, with replay and human approval (T-POI-3) |
| Final state | **PARCIALMENTE RESUELTA** |

### L-041 — Deployed exclusions not monitored

| | |
|---|---|
| Previous state | Rolled back by hand only |
| Technical cause | An exclusion's failure mode leaves no event of the excluded rule |
| Solution | **Exclusion watch** (ADR-0019 §3) in the API's rule monitor (every minute): for each enforced exclusion, events at its path and target since enforcement where another CRS detection rule matched the same target, or whose source had reputation, bot or behaviour events. When `exclusion_watch_sources` distinct sources (default 3, 0 = off) sent such requests, the exclusion is retired and the site published, audited as a system action. Retiring an exclusion is the fail-safe direction; the learning engine (least trusted writer, ADR-0007) cannot trigger it. Figures shown on the dashboard for every enforced exclusion |
| Files | `controlplane/api/shadow.go`, `controlplane/api/learning.go` (`MonitorRules`), migration 000010, `web/src/pages/Learning.tsx`, `docs/operations/runbook.md` |
| Migrations | 000010 (`exclusion_watch_sources`) |
| Tests | **DB:** two attack sources (another rule on the target) → nothing; an attack on another target ignored; third source (detection-only, origin status) → retired with the reason, audited. **Lab:** see below |
| Results | Attack-like traffic at an excluded field gives the field back to CRS within a minute |
| Residual risk | An attack matched only by the excluded rule, with no other detection rule on that field and from an unflagged source, stays unseen. An attacker can deliberately send attack-like requests to re-enable a false positive (availability, not a bypass) |
| Final state | **MITIGADA** |

### L-042 — Virtual patch evaluated after CRS

| | |
|---|---|
| Previous state | Patch in `after-crs.conf`; CRS refused first on blocking sites |
| Technical cause | Placement of the generated patch |
| Solution | Patches (enforced and shadowed) go to `before-crs.conf`, at phase 2, before CRS's phase-2 rules (ADR-0019 §2). A patch only denies, so it never weakens CRS. In shadow it logs every match, also those CRS refuses, so its added value is measured |
| Files | `dataplane/publish/publish.go` (+ test), `controlplane/api/learning_test.go`, `tests/phase6/e2e.py` |
| Migrations | None |
| Tests | **Unit/DB:** both kinds in `before-crs.conf`, exclusion before patch, nothing in `after-crs.conf`. **Lab:** see below |
| Results | On a blocking site the patch refuses first and its event carries only its own rule; CRS does no work for that request |
| Residual risk | On a detection-mode site the patch logs, like every rule: that is the site's mode. A chained rule is recorded with its id twice in the event (chain start and chained rule) |
| Final state | **RESUELTA** |

## Tests and results

| Test | Result | Evidence |
|---|---|---|
| Unit (`-race`, every Go module) | all pass; gofmt and vet clean | `unit-tests.txt` |
| DB integration (PostgreSQL 17, production grants) | migrations up/down/up OK; 55 tests pass, including `TestShadowStageAndExclusionWatch`, the learning workflow, the cross-tenant suite and the learning engine with its role | `lab-db-test.txt` |
| Lab e2e stage 5 (real CRS 4.25.2, learning service, dashboard API) | **38/38** (run 2). Run 1: 37/38, the only failure an over-strict check of the patch's event (its id appears twice), fixed in the test | `lab-e2e-stage5.txt`, `lab-e2e-stage5-r1.txt` |
| Lab regression Phase 6 (direct approval flow, shadow off) | 39/39 | `lab-regression-phase6.txt` |
| Dashboard | type-check and Vite build pass | CI `web` |

**Lab e2e stage 5, what it showed** (sites shop in block mode, blog in detection mode):
- **L-040:** four sources of a false positive (CRS 930120 on `ARGS:message`) gave an exclusion candidate on shop (site threshold 4) and none on blog (organization threshold 5).
- **L-040, multi-rule:** five posts about a union election each matched 942190 and 942270 on `ARGS:message`. The first analysis proposed nothing. After one operator report, the second proposed one exclusion of both rules, and replay unblocked 5 of 5 posts. Once promoted, a new post was served, and an SQL injection in the same argument was still refused.
- **L-038:** the approved exclusion started in shadow. It was not in the bundle, CRS still refused the comment (403), and the shadow figures counted that refusal as one it would unblock. Promoted with a reason, it was published and the comment was served (200).
- **L-041:** SQL injection in the excluded argument from three sources was refused by other CRS rules. Within the monitor's next minutes the exclusion was retired ("attack-like requests at the excluded target from 3 sources"), and the comment was refused again (403). Promotion and rollback are in the audit log, and the hash chain verifies.
- **L-042 / L-038:** the virtual patch in shadow was loaded before CRS, log-only. It matched both campaign attacks (2 sources), and the figures showed it added nothing CRS did not already refuse. Promoted, it refused the next attack first: the event carries only the patch's rule (403, source waf).

## Defects and findings during the stage

| Finding | Found by | Outcome |
|---|---|---|
| `tests/phase2/db-test.sh` waited for PostgreSQL with `pg_isready` on the Unix socket. The image's temporary init server listens there, so `migrate` could connect while the database was still starting ("the database system is starting up"); two runs failed this way, one earlier run passed by timing | Stage 5 DB runs 2 and 3 | The wait checks over TCP (`-h 127.0.0.1`), which the init server does not open |
| `TestCrossTenantNegativeSuite` and `tests/phase6/e2e.py` assumed approval enforces at once and patches after CRS | Stage 5 DB run 1 | The cross-tenant test checks the version header (shipped in either mode); the Phase 6 test turns the shadow stage off and looks for patches before CRS |
| A chained rule (the virtual patch) appears twice in an event's rule ids | Stage 5 lab run 1 | Recorded as residual of L-042; the lab test compares the set of ids |
| The lab organization holds more than 100,000 events (earlier phases' load and soak tests), so each analysis reads the newest 100,000 (ADR-0013's bound) | Stage 5 lab runs | Existing bound; the newest events are the ones analysed |
