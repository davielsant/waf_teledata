# 01 — Executive Architecture Proposal

Status: **DRAFT — Phase 0** · Owner: Architecture · Last updated: 2026-12-07

## 1. What we are building

A self-hosted Web Application Firewall (WAF) platform. It runs as a reverse proxy between the Internet and the organization's origin servers. Every public HTTP/HTTPS request is terminated, inspected and policed before it reaches an origin. The platform adds threat intelligence, behavioral detection and a learning engine. The learning engine proposes rules but never deploys them on its own.

## 2. Guiding decisions (summary)

| # | Decision | Rationale |
|---|----------|-----------|
| D1 | **One data-plane binary**: Caddy v2 built with `xcaddy` + `coraza-caddy` + our own Caddy modules (intel lookup, rate limit, behavioral signals, event emitter). | A single Go process with no network hop for inspection. Caddy's module system lets us add our own enforcement without forking. *Conditional on the Phase 0 PoC (ADR-0002).* |
| D2 | **The data plane depends on nothing to enforce**: config, CRS, custom rules and the threat-intel snapshot are local files loaded into memory. | Protection survives control-plane, DB, Valkey, feed and AI outages (spec §4, §19). |
| D3 | **Config is shipped as signed, versioned bundles**, applied atomically through Caddy's admin API (Unix socket only), health-checked, with automatic rollback. | Atomic updates, rollback, integrity verification (spec §6, §18). |
| D4 | **Control plane = Go API + React/TS SPA + PostgreSQL + Valkey**, reachable only on the management network/VPN. | Spec §5, §16. Valkey holds sessions, job queues and short-lived counters. It is never on the enforcement path. |
| D5 | **Learning engine = separate Python service** with read access to events and write access *only* to `candidate_rules` / analysis tables. | Isolation plus poisoning resistance. Generated rules need human approval (spec §10–11). |
| D6 | **Events go through a local NDJSON spool** on the WAF node. The control-plane ingestor tails the spool into PostgreSQL (partitioned by time). OpenSearch is an optional sink. | Back-pressure never blocks traffic. Spool rotation bounds disk use. |
| D7 | **Fail-closed inspection**: if Coraza errors on a transaction, the request is rejected (HTTP 503) and the error is logged. A per-site emergency override exists, but it is audited, time-boxed and visible on the dashboard. | Spec §19: never silently bypass. |
| D8 | **Multi-tenancy is prepared in the data model**: `org_id` on every tenant-owned row, PostgreSQL Row-Level Security, tenant-scoped API authorization. Stage 1 runs one org. | Spec §17 without a Stage 1 distributed footprint. |
| D9 | **Docker Compose on one Linux host**, isolated internal networks, no Kubernetes. | Spec §5, §24. |
| D10 | **Fallback data-plane options** if the PoC fails: (a) HAProxy + `coraza-spoa`, (b) NGINX + ModSecurity v3 (libmodsecurity, OWASP). Both run the same CRS. | Spec §5: don't choose on convenience alone. |

## 3. High-level picture

```
                Internet
                   │  80/443 (TCP/UDP for HTTP/3)
         ┌─────────▼──────────┐
         │ Perimeter FW / NAT │
         └─────────┬──────────┘
                   │  DMZ / WAF public VLAN
 ┌─────────────────▼──────────────────────────────────────────┐
 │ WAF NODE (single Linux host, Docker Compose)               │
 │                                                            │
 │  DATA PLANE (net: edge, origin)                            │
 │   waf-proxy = Caddy + Coraza + CRS + waf modules           │
 │     ├─ TLS termination / ACME                              │
 │     ├─ intel snapshot (in-memory radix tree)               │
 │     ├─ rate limit / bot score (in-memory)                  │
 │     └─ event spool (NDJSON, local volume)                  │
 │   waf-agent (bundle verify/apply/rollback, health)         │
 │                                                            │
 │  CONTROL PLANE (net: mgmt, internal) — not public          │
 │   api (Go) · web (React) · postgres · valkey · ingestor    │
 │   intel-worker (feeds) · learning (Python)                 │
 │   optional: prometheus · grafana · opensearch              │
 └───────┬────────────────────────────────────┬───────────────┘
         │ origin VLAN (WAF-only ACL)         │ mgmt VLAN / WireGuard
   ┌─────▼──────┐                       ┌─────▼──────┐
   │ Origins    │                       │ Admins     │
   └────────────┘                       └────────────┘
```

## 4. What Stage 1 is, and is not

**Is:** one WAF host protecting a small number of domains. It runs real CRS enforcement, local threat intel, behavioral rate limiting, an admin dashboard, auditing and SIEM export.

**Is not:** highly available (it is one node, and we do not claim HA). It is not a volumetric DDoS scrubber (see the risk register). It is not multi-tenant in operation, only in its data model.

## 5. Path to Stage 2

- `waf-agent` already pulls signed bundles. N nodes pulling the same bundle gives shared configuration without redesign.
- The intel snapshot is a file artifact, so it replicates through bundle distribution.
- Rate-limit state moves from in-memory to Valkey (or node-local plus gossip) only when multi-node actually needs it.
- Tenant isolation is enforced in the DB (RLS) and the API from day one. Phase 9 validates it and does not redesign it.
