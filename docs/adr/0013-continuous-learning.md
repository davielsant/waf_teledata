# ADR-0013 — Continuous learning: candidates, replay, approval, versions

**Status:** Accepted · 2026-12-15 (Phase 6). Refines ADR-0007; changes the learning engine's language (see 1).

## Context

Phase 6 (roadmap doc 11) adds pipelines, clustering, candidate SecLang, a replay harness, FP evaluation, an approval workflow, versioning and rollback. Required evidence: a generated rule cannot reach production without approval (negative test), and replay metrics are reproducible.

What the engine can learn from is limited by design:
- The data plane stores only security events: redacted, no bodies, no cookies, no allowed requests (CLAUDE.md rule 10).
- An event carries the method, the URI (sensitive query values masked), the User-Agent and, per matched rule, the CRS log data (`Matched Data: … found within ARGS:q: …`).

## Decision

1. **Language: Go, not Python.**
   - The replay must run the same engine as the data plane: Coraza v3 with the RE2 `@rx` operator (ADR-0008), the pinned CRS and the site's own directives. In Go, the replay links exactly those libraries.
   - The analysis is deterministic grouping and counting, which needs no numeric stack.
   - Go means one toolchain, no new runtime, and no new dependency to license-check (Coraza, go-re2 and pgx are already in the inventory).
   - Python stays possible for later research, but nothing in the gate path depends on it.
   - Service `learning` (binary `waf-learn`, module `learning/`).
2. **Isolation (ADR-0007).** DB role `waf_learning`:
   - SELECT on events, sites, false-positive reports and the rule catalogue (to avoid duplicates);
   - DML on `learning_jobs`, `candidate_rules` and `candidate_rule_tests` only;
   - no access to `rule_versions`, `rule_deployments`, `approvals`, users or the audit log.

   A trigger refuses any candidate state other than `proposed` / `failed` written by that role, and any change to a decided candidate. The container has no signing key, no bundle volume and no API credentials, and is only on the `ctrl` network.
3. **Pipeline** per organization and job: extract → cluster → generate → lint → replay → store.
   - **Jobs:** scheduled (`LEARN_INTERVAL`, default 1 h) or queued from the dashboard.
   - **Window:** the last 7 days, at most 100,000 events per organization.
4. **Clustering** of Coraza events by (site, method class, path template, CRS rule, target). The path template replaces numeric, hexadecimal and UUID segments with `*`. Each event and source is classified:
   - **Attack-like:** two or more CRS attack rules, an anomaly score ≥ 10, or a source flagged elsewhere.
   - **Flagged source:** a source with reputation, bot, rate-limit or brute-force events, or attack-like events on another target.
   - **Benign-looking:** only this one CRS detection rule matched, from an unflagged source.
5. **Two candidate kinds** (SecLang from fixed templates; the engine never writes free-form rules):
   - **`exclusion` (false-positive fix).**
     - **Trigger:**
       - a cluster of benign-looking events from ≥ 5 distinct sources (≥ 2 when an operator reported one of its events as a false positive);
       - ≥ 3 distinct values;
       - ≤ 10 % flagged sources.
     - **Rule:** a path-scoped `ctl:ruleRemoveTargetById=<rule>;<target>` at phase 1. It is placed **before** CRS, like the human exclusions in the site configuration.
     - **Limits:** CRS rules 911000–944999 only, and targets as allowed for human exclusions.
   - **`virtual-patch` (pin an attack campaign).**
     - **Trigger:** a cluster of attack-like events from ≥ 3 sources whose matched values share a word sequence (two or more words, present in ≥ 80 % of samples).
     - **Rule:** a phase-2 `deny` chained on the exact path (or literal prefix) and target, matching `(?i)word1[^a-z0-9]{1,10}word2…` after URL decoding. It is placed **after** CRS.
   - Generated rule IDs come from a sequence in 1,100,000–1,199,999 (rules/README.md).
6. **Linter** (before replay; a failed lint is stored as `failed`, never offered for approval):
   - the rule must parse in Coraza;
   - every rule ID must be in the generated range;
   - actions come from an allow-list;
   - no `ctl:ruleEngine`, `ruleRemoveById`, `SecRuleRemove*`, `exec`, `setvar` or file operators;
   - exclusions may only remove targets of CRS detection rules;
   - a virtual patch must deny, log and carry a message.
7. **Replay harness.** It rebuilds each site's Coraza directives with the same template as the bundle (`sitecfg.CorazaDirectives`; engine forced to `On`) and runs three request sets, with and without the candidate:
   - **cluster samples:** up to 50, reconstructed from events (URI, method, User-Agent; the matched value goes back into the query or a form body);
   - **legitimate corpus:** `learning/corpus/legit.json`, benign values injected into the candidate's target at its path;
   - **attack corpus:** `learning/corpus/attacks.json`, payloads injected the same way.

   Metrics:
   - **exclusion:** samples unblocked; legitimate requests unblocked; **attack regressions** (corpus attacks blocked before and not after; shown, never hidden);
   - **virtual patch:** samples matched (true positives); legitimate requests matched (false positives); attacks matched.

   Reproducibility: inputs are sorted and hashed (`inputs_sha256` = candidate + samples + corpus + CRS version + site directives). The same inputs give the same counts. CPU cost is measured separately and labelled as measured (it varies).
8. **Approval and versions.**
   - Permission `rules:approve` (admin, operator). A required count of distinct approvers (`learning_settings.required_approvals`, 1 or 2) must approve the candidate.
   - The approving request creates `rules` (one per site and fingerprint) and `rule_versions` (version n+1, author_kind `learning`) in the same transaction as its audit record.
   - **Rejection** is final for that fingerprint and SecLang.
   - **Publication** reads the effective version of every rule, meaning the latest version that is not retired, through a definer function (node-wide, like the site configurations). It writes `rules/sites/<site>/before-crs.conf` and `after-crs.conf`, and records `rule_deployments`.
   - **Rollback** retires the effective version, so the previous version (or none) takes effect, and publishes immediately.
9. **Post-deploy monitoring.** Operators can report an event as a false positive (`false_positive_reports`). An API loop retires a deployed virtual patch when its events collect at least `auto_rollback_reports` reports (default 3, 0 = off) since the version was created, then publishes. These are audited as system actions.
10. **Nothing generated is loaded without approval.**
    - `rules/generated/` and `rules/testing/` are never bundled.
    - Bundles contain only approved, unretired versions.
    - The learning role cannot write versions, approvals or bundles.

## Consequences

- **FP evaluation is limited by the data.** Allowed traffic is not stored, so FP evaluation uses a versioned legitimate corpus plus the site's own events, not a full traffic sample (L-038). A reviewer sees exactly which inputs the metrics come from.
- **Replay is not a byte-exact copy of the original requests.** Samples are rebuilt from redacted events: no cookies, no headers beyond the User-Agent, no bodies except the matched value (L-039).
- **Poisoning (T-POI-3).** An attacker with many addresses can create benign-looking clusters and obtain an exclusion candidate. The mitigations are:
  - the source and flag thresholds;
  - attack regressions shown in replay;
  - human approval;
  - path- and target-scoped rules only.

  Approval stays a human judgement.
- **Exclusions cannot be monitored after deployment** the way virtual patches can: an exclusion removes detections, so its failure mode is silence. They can only be rolled back by hand.
