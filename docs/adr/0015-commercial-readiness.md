# ADR-0015 — Commercial readiness: organizations, isolation, nodes, metering

**Status:** Accepted · 2026-12-16 (Phase 9). Refines ADR-0006.

## Context

Phase 9 (roadmap doc 11) covers:
- tenant isolation validation;
- organization management;
- delegated administration;
- multi-node agents;
- usage metering.

Required evidence: a cross-tenant negative test suite, and configuration sync between two nodes.

Until now one organization was assumed (ADR-0006, Stage 1). Several node-wide behaviours let one organization affect another:
- **Publication** shipped every organization's saved (even unpublished) sites (L-030).
- **Threat-intel entries and automatic blocks** applied to every site on the node (L-032, L-045).
- **Manual intel entries** could be listed and removed across organizations: found while designing this phase.

## Decision

1. **Provider organization and platform role.**
   - One organization is the provider (`organizations.provider`: the installation's first one, Teledata). Its users may hold the role `platform`, which can never be granted in any other organization.
   - **What `platform` may do:**
     - manage organizations;
     - create an organization's first administrator;
     - enrol nodes;
     - read usage of every organization;
     - manage threat-intel feed sources, which apply to everyone.
   - **What it may not do:** read another organization's events, sites, rules or users (the API never sets another `app.org_id` for platform reads; RLS stays forced).
2. **Organization lifecycle** (delegated administration).
   - **Creation.** The platform creates an organization (name, slug) and its first administrator (a one-time temporary password, MFA enrolment at first login).
   - **Delegation.** From then on the organization's admins manage their own users, sites, rules and policies.
   - **Suspension:**
     - login is refused and sessions are revoked;
     - its sites leave the next publication, so their hosts get 421 (fail closed, never proxied uninspected);
     - reactivation restores them at the next publication.
   - Every platform action is audited in the provider's chain and in the organization's chain.
3. **Per-organization publication (closes L-030).**
   - `sites.published_config` holds what an organization last published. A publication by organization X:
     - copies X's saved configurations into `published_config` (and drops X's deleted sites);
     - builds the node bundle from every organization's published configuration, so another organization's unpublished drafts never go live.
   - Generated rules (ADR-0013) follow the same rule: a version becomes effective when its organization publishes after approving it.
4. **Per-organization threat intelligence (closes L-032, L-045).**
   - **Scoping.** `threat_indicators.org_id` is NULL for feeds (global, platform-managed) and set for manual entries, manual allows and automatic-response blocks. RLS: an organization sees global rows and its own; the intel worker writes only global rows.
   - **Snapshot.** Snapshot entries carry an optional `org`. Format 2 is understood alongside format 1, so the data plane must be upgraded before the control plane.
   - **Evaluation.** `waf_intel` gets the site's organization in its configuration and evaluates global entries plus that organization's entries: allow, then block, then score. An organization's allow entry can override a feed block for its own sites only.
5. **Multi-node agents.**
   - **Enrolment.** The platform enrols a node: name, plus a random token shown once; only its SHA-256 is stored.
   - **Pull mode.** `waf-agent` with `CONTROL_URL` and `NODE_TOKEN_FILE`:
     - asks the API for the latest bundle and intel versions;
     - downloads what it lacks (signed archives, kept by the API at publication);
     - puts them in its local inbox, where the existing Ed25519 verification, probes and rollback apply unchanged. The transport needs no trust for integrity.
     - reports its applied versions and probe address.
   - **Isolation.** Nothing on the request path calls the control plane (ADR-0001); pulling is the agent's background loop.
   - **Certificates.** Nodes need shared Caddy storage (the same file system), or each node obtains its own.
   - **Dashboard.** Shows each node's applied versions against the latest (in sync or behind).
6. **Usage metering (closes L-023).**
   - **Counting.** `waf_ratelimit` (present on every inspecting site) counts requests per site in memory and writes one usage record per site and minute to the spool.
   - **Storage.** The ingestor adds them to `usage_hourly` (per organization, site and hour); blocked and detected counts come from the stored events.
   - **Visibility.** Organizations see their own usage; the platform sees every organization's totals.
   - The counts are measured, never estimated, and are lost only when the spool is full (ADR-0005).

## Consequences

- **Upgrade order.** The data plane must be upgraded before the control plane (snapshot format 2).
- **Shared infrastructure.** One node still serves every organization's sites: a resource-heavy tenant can affect others' latency. Hard resource isolation needs dedicated nodes per organization (L-050).
- **Shared Caddy storage.** Multi-node needs it for certificates. Behavioural state (rate limits) stays per node (L-035).
