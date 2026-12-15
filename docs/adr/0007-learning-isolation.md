# ADR-0007 — Learning engine isolation

**Status:** Accepted · 2026-12-07 · Refined by ADR-0013 (implementation in Go, Phase 6)

**Decision.**
- The `learning` service has a DB role with SELECT on events/aggregates and DML only on `learning_jobs`, `baselines`, `candidate_rules`, `candidate_rule_tests` and `analysis_*`. It has no API credentials that can approve or deploy.
- Candidate rules pass, in order: SecLang parse → policy linter (no `ctl:ruleEngine=Off`, no `pass,nolog` on high-severity chains, no ID collisions, an allowed ID range) → replay → FP evaluation → human approval (configurable two-person rule) → a bundle.
- An LLM is optional, local-only and advisory. Its inputs treat all traffic as quoted untrusted data. Its outputs go through the same gates.
- Baselines use robust statistics, exclude flagged sources, and changes above a drift threshold are reviewed.

**Consequences.** Slower adoption of new rules (by design). Approval latency is a tracked metric.
