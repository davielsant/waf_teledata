# Architecture Decision Records

Format: Context → Decision → Consequences. Status values: Proposed, Accepted, Superseded.

| ADR | Title | Status |
|-----|-------|--------|
| [0001](0001-data-plane-control-plane-separation.md) | Data plane / control plane separation | Accepted |
| [0002](0002-data-plane-technology.md) | Data-plane technology: Caddy + coraza-caddy | Accepted (2026-12-14) |
| [0003](0003-signed-config-bundles.md) | Signed, versioned config bundles with automatic rollback | Accepted |
| [0004](0004-fail-closed-inspection.md) | Fail-closed inspection | Accepted |
| [0005](0005-event-pipeline-spool.md) | Local spool event pipeline | Accepted |
| [0006](0006-tenancy-model.md) | Tenancy: shared schema, org_id + RLS | Accepted |
| [0007](0007-learning-isolation.md) | Learning engine isolation and human approval | Accepted |
| [0008](0008-regex-engine-and-inspection-limits.md) | RE2 regex engine and explicit inspection resource controls | Accepted (2026-12-14) |
| [0009](0009-security-events-audit-writer.md) | Security events through a Coraza audit-log writer plugin | Accepted (2026-12-14) |
| [0010](0010-dashboard-security.md) | Dashboard security: MFA, sessions, CSRF/XSS, RBAC, RLS, audit chain | Accepted (2026-12-14) |
| [0011](0011-threat-intelligence.md) | Threat intelligence: feeds, corroboration, expiry, signed snapshot channel | Accepted (2026-12-15) |
| [0012](0012-behavioural-detection.md) | Behavioural detection: rate limits, login protection, baseline, bot score, verified crawlers | Accepted (2026-12-15) |
| [0013](0013-continuous-learning.md) | Continuous learning: Go engine, candidates, replay with the data-plane engine, approval, versions, rollback | Accepted (2026-12-15) |
| [0014](0014-advanced-protection.md) | Advanced protection: OpenAPI schema validation, proof-of-work challenges, bounded automatic response | Accepted (2026-12-15) |
| [0016](0016-inspection-performance-and-admission.md) | Inspection performance (prefilter, Coraza 3.8.2), split JSON injections, admission bounds per site/organization/node | Accepted (2026-12-16) |
| [0017](0017-websocket-and-response-inspection.md) | WebSocket message inspection, per-site response inspection, wider OpenAPI coverage | Accepted (2026-12-17) |
| [0015](0015-commercial-readiness.md) | Commercial readiness: provider and platform role, per-organization publication and intel, pull-mode nodes, usage metering | Accepted (2026-12-16) |
| [0021](0021-availability.md) | Proxy start from the last verified bundle, shared service address between nodes (keepalived), node pools per organization | Accepted (2026-12-23) |
| [0020](0020-platform-security.md) | Security keys and administrator recovery, login throttle in PostgreSQL, per-site response header policies, PostgreSQL TLS only, control-only management host with node event upload | Accepted (2026-12-22) |
| [0019](0019-learning-shadow-and-monitoring.md) | Shadow stage and promotion of generated rules, virtual patches before CRS, exclusion watch with automatic retirement, per-site thresholds and multi-rule false positives | Accepted (2026-12-22) |
| [0018](0018-shared-behaviour-state.md) | Shared behaviour state through the agent and control plane, login failure detection and per-account locks, stuffing answered with challenges, shared challenge key | Accepted (2026-12-22) |
