# ADR-0004 — Fail-closed inspection

**Status:** Accepted · 2026-12-07

**Decision.**
- An inspection error on a transaction → reject (503) plus an `inspection_error` event.
- No bundle / invalid bootstrap → serve 503. Never proxy uninspected.
- Bodies larger than the limit → reject (413) in blocking mode.
- A per-site `fail_open_emergency_until` exists for business-critical availability. It requires the admin role plus MFA re-authentication. It must have an expiry of at most 24 h, is audited, and shows a persistent dashboard banner and an alert. It is off by default.
- There is **no** network path around the WAF (no DNS/NAT fallback to the origin).

**Consequences.** WAF faults become visible outages instead of silent exposure. Operators need runbooks (Phase 8) for fast recovery.
