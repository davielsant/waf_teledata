# ADR-0001 — Data plane / control plane separation

**Status:** Accepted · 2026-12-07

**Context.** Spec §4/§19 require the WAF to keep protecting sites when the AI engine, DB, dashboard, analytics or feeds are down.

**Decision.** The data plane (`waf-proxy`, `waf-agent`) enforces using only local, in-memory state loaded from local files. It makes no synchronous calls to PostgreSQL, Valkey, OpenSearch, the API, the learning engine or external feeds while serving requests. Communication is limited to: config bundles in (signed), events out (local spool).

**Consequences.**
- Intel and rate-limit state lag the control plane by one bundle/snapshot interval (target ≤ 60 s).
- Stage 1 rate limiting is node-local, so multi-node shared counters are deferred to Stage 2.
- Control-plane outages degrade visibility and management only.
