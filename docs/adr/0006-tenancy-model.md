# ADR-0006 — Tenancy model

**Status:** Accepted · 2026-12-07

**Decision.** Shared database and shared schema, with `org_id` on every tenant-owned row. PostgreSQL RLS is enabled **and forced**, keyed on `current_setting('app.org_id')`, which the API sets per transaction from the authenticated session (never from request input). Service DB roles do not have `BYPASSRLS`. Stage 1 creates a single organization.

**Alternatives.** Schema-per-tenant or DB-per-tenant (stronger isolation, heavier operations). Revisit for large or regulated customers in Stage 2. The application layer does not assume shared-schema-only.

**Consequences.** Every query path must run inside a tenant-scoped transaction. CI includes cross-tenant negative tests from Phase 3 onward.
