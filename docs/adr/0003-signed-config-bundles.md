# ADR-0003 — Signed, versioned config bundles

**Status:** Accepted · 2026-12-07

**Decision.** All data-plane configuration (Caddy JSON, Coraza directives, rules, intel snapshot) ships as an immutable bundle with a manifest of SHA-256 hashes, signed with Ed25519. `waf-agent` verifies, validates, applies through the Caddy admin Unix socket, runs synthetic probes, and rolls back to the last known-good bundle on any failure. The Caddy admin API is never exposed over TCP.

**Consequences.** No hand edits on nodes (drift is detected by hash). Every production change maps to a bundle version, its approvals and an audit record. Multi-node Stage 2 reuses the same mechanism.
