# ADR-0019 — Shadow stage, exclusion monitoring and per-site thresholds for generated rules

**Status:** Accepted · 2026-12-22 (Phase 10, stage 5). Extends ADR-0013.

## Context

- **L-038:** false-positive evaluation uses a 40-value corpus and the site's recorded events; allowed traffic is never stored (CLAUDE.md rule 10). An approved rule enforced at once, with no log-only stage.
- **L-040:** exclusions are learned only from requests where one CRS detection rule matched. A false positive that trips two rules is classed as an attack. Thresholds are fixed.
- **L-041:** a deployed exclusion is not monitored: its failure mode (an attack passing) leaves no event of the excluded rule. Exclusions were rolled back by hand only.
- **L-042:** a virtual patch runs after CRS. On a blocking site CRS refuses first, so the patch's own matches are invisible (no events, no false-positive reports, no automatic rollback), and its added value cannot be measured.

## Decisions

### 1. Shadow stage (L-038, L-042)

- A rule version has a **mode**: `shadow` or `enforce`.
- **Approval** creates the version in `shadow` when the organization's `shadow_stage` setting is on (the default). An approver may enforce a virtual patch at once (`skip_shadow`, audited) when a campaign must be stopped now. Exclusions always go through shadow when the setting is on.
- **Promotion** (`POST /api/rules/{id}/promote`, with a reason) is a human action: approve and publish permissions, audited, published at once. Nothing is promoted automatically (ADR-0007).
- **In shadow:**
  - **Virtual patch:** deployed as `pass,log` with `ctl:auditEngine=On`, so every match becomes an event while the request continues. The bundle builder derives this form from the approved text; the linter checks it.
  - **Exclusion:** not deployed (CRS unchanged). Its effect is computed from the events CRS keeps producing.
- **Shadow metrics** come from real traffic, since the version was created:
  - **patch:** matches, sources, matches on requests that nothing else blocked (what the patch would add), and how many of those came from sources not flagged elsewhere (possible false positives);
  - **exclusion:** requests in which the excluded rules matched the target, requests it would unblock (no other detection rule matched), sources, and attack-like requests at the target (another detection rule on the same target, or a flagged source).

  No request content is stored for this: only the events that already exist.
- **Re-versioning.** The effective version is the latest approved one. A new version in shadow replaces the previous version, so a re-approved virtual patch logs instead of blocking until promoted. This is the safe direction for an exclusion (CRS blocks again). For a patch, the approver can skip shadow.

### 2. Virtual patches before CRS (L-042)

Virtual patches (both modes) are placed in `before-crs.conf`, at phase 2, before CRS's phase-2 rules, instead of after CRS. On a blocking site the patch decides first:
- its matches are recorded as its own events;
- false-positive reports and automatic rollback apply to it;
- CRS work is skipped for those requests.

A patch only denies, so it never weakens CRS. On a detection-mode site it logs, like every other rule: that is the site's mode.

### 3. Exclusion monitoring after enforcement (L-041)

- The API's rule monitor watches each enforced exclusion. It looks for attack-like requests at the excluded target and path since enforcement:
  - another CRS detection rule matched the same target; or
  - the request came from a source flagged by reputation, bot or behaviour events or by multi-rule attacks.
- When `exclusion_watch_sources` distinct sources (default 3, 0 = off) sent such requests, the exclusion is retired and the site published: CRS inspects the target fully again. This is an audited system action.
- **Retiring an exclusion is the fail-safe direction.** The worst case is an attacker re-enabling a false positive, not passing an attack. Virtual patches keep their operator-report trigger: removing a patch removes protection, so it never follows from traffic alone.
- The monitor runs in the API and reads events itself. The learning engine, isolated by ADR-0007, cannot trigger a rollback.

### 4. Thresholds and multi-rule false positives (L-040)

- **Thresholds are settings.** Minimum sources, minimum distinct values and the maximum share of flagged sources:
  - per organization, in `learning_settings`;
  - optionally per site, in `learning_site_thresholds`, which overrides the organization's values.

  Defaults are unchanged (5, 3, 10 %).
- **Multi-rule false positives.** A cluster where every detection rule of each request matched the same target (2 or 3 rules) can become a candidate, but only when an operator reported at least one of its events as a false positive. That report is the human evidence that the multi-rule match is benign. The candidate removes those rules from that target only (one rule with up to three `ruleRemoveTargetById` actions, all on the same target). Replay shows the attack regressions as for any exclusion. Events reported as false positives no longer flag their source as an attacker.

## Alternatives rejected

- **Deploy a shadow exclusion as a log-only copy of the CRS rule.** Copying CRS rules into generated text needs `setvar` and the scoring chain, which the policy forbids. The events CRS already produces give the same information.
- **Automatic promotion after a clean shadow period.** Promotion is the moment a rule starts to change what the site serves. It stays a human decision.
- **A watch rule with libinjection on the excluded target.** When the excluded rule is itself a libinjection rule, the watch fires on the very values that caused the false positive.
- **Rollback from the learning engine.** The engine is the least trusted writer (ADR-0007). It must not be able to remove protection.

## Consequences

- **Migration 000010:**
  - `rule_versions.mode`, `enforced_at` and `promoted_by`;
  - new settings columns;
  - `learning_site_thresholds`;
  - `node_generated_rules()` returns the mode.

  Existing versions become `enforce`.
- **Approvals do not enforce until promoted,** unless the shadow stage is turned off or the approver skips it for a patch.
- **What stays unseen:** an attack matched only by an excluded rule, with no other detection rule on the target and from an unflagged source.
- **Linter:** an exclusion may carry up to three `ctl` actions, all on one target. The shadow form of a virtual patch is a separate checked form.
