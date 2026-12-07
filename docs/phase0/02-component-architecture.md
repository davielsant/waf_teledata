# 02 — Technical Component Architecture

Status: DRAFT — Phase 0

## 1. Components

### 1.1 Data plane

| Component | Tech | Responsibility | Depends on at runtime |
|-----------|------|----------------|------------------------|
| `waf-proxy` | Caddy v2 custom build (`xcaddy`) | TLS termination, ACME, HTTP/1.1/2/3, reverse proxy, LB, health checks, WebSocket, header policies | Local files only |
| ↳ `coraza` handler | `github.com/corazawaf/coraza-caddy/v2` + Coraza v3 | SecLang engine, CRS v4, anomaly scoring, paranoia levels, DetectionOnly/On | In-process |
| ↳ `waf_intel` (ours) | Caddy HTTP middleware | Block/score by IP/CIDR/ASN from the signed snapshot (radix tree). Hot-reloads on bundle apply. | Snapshot file |
| ↳ `waf_ratelimit` (ours) | Caddy middleware | Token buckets per IP / session / endpoint / site, plus connection caps. Emits behavioral signals. | In-memory (Valkey optional in Stage 2) |
| ↳ `waf_bot` (ours) | Caddy middleware | Bot score (UA, header order, verified-crawler rDNS/IP ranges, velocity). Challenge hook (Phase 7). | In-memory |
| ↳ `waf_events` (ours) | Caddy middleware | Correlation ID, redacted JSON security event, request telemetry → spool | Local volume |
| `waf-agent` | Go | Pull or receive config bundles, verify the Ed25519 signature, `caddy validate`, apply via admin Unix socket, probe, roll back. Reports health. | Control-plane API *for updates only* |

Middleware order inside each site route:
`request-id → waf_intel → waf_ratelimit → waf_bot → coraza → reverse_proxy` and, on response, `coraza (phase 3/4, optional) → waf_events`.

Intel and rate-limit run before Coraza on purpose. Cheap rejections should not pay the cost of CRS evaluation.

### 1.2 Control plane

| Component | Tech | Responsibility |
|-----------|------|----------------|
| `api` | Go (`net/http` + chi), REST/JSON, `slog` | AuthN (password + TOTP/WebAuthn), RBAC, tenant scoping, CRUD for sites/policies/rules, approval workflow, audit, bundle build and signing |
| `web` | React + TypeScript (Vite), served as static files by `api` | The 17 dashboard sections. No direct DB access. |
| `ingestor` | Go | Tails the WAF spool, validates the event schema, writes partitioned `security_events`, updates aggregates, optional fan-out to OpenSearch/syslog/webhook/Wazuh |
| `intel-worker` | Go | Feed connectors, normalization, dedup, scoring, expiry. Builds the intel snapshot. |
| `learning` | Python 3.12+, scikit-learn, numpy/pandas | Baselines, anomaly detection, clustering, candidate SecLang generation, replay, FP evaluation. Writes only to the `candidate_*` and `analysis_*` tables. |
| `postgres` | PostgreSQL 17 | Source of truth. RLS for tenant isolation. |
| `valkey` | Valkey 8 | Sessions, job queues, API rate-limit counters, pub/sub for UI live updates |
| `prometheus` / `grafana` | optional | Metrics and dashboards (note: Grafana is AGPLv3, see the license inventory) |
| `opensearch` | optional | Full-text event search at higher volume |

## 2. Trust boundaries

1. **Internet ↔ waf-proxy**: everything is hostile.
2. **waf-proxy ↔ origins**: only the WAF reaches origins. Origins enforce this with firewall ACLs and, optionally, mTLS.
3. **Data plane ↔ control plane**: one direction for config (signed bundles). Events go one direction through the spool. The admin API of Caddy listens **only on a Unix socket** inside the proxy container's volume, shared with `waf-agent`.
4. **Admin ↔ control plane**: management VLAN/VPN only, TLS, MFA.
5. **Learning engine**: treats all event content as untrusted data. It has no credentials that can deploy rules.

## 3. Rule repositories

```
rules/
  official/    CRS release, pinned by version + checksum (read-only)
  custom/      human-authored SecLang, reviewed
  generated/   output of the learning engine (never loaded by production)
  testing/     candidates under replay / shadow evaluation
  approved/    approved, awaiting a deployment window
  production/  materialized from DB versions at bundle-build time (never hand-edited)
```

The DB tables `rule_versions` and `rule_deployments` are authoritative. The directories are working copies and export targets.

## 4. Configuration bundle

```
bundle-<org>-<version>.tar.zst
  manifest.json        version, parent, created_by, approvals, sha256 of each file
  caddy.json           full Caddy config (generated)
  coraza/<site>.conf   per-site Coraza directives (mode, PL, exclusions)
  rules/crs/…          pinned CRS
  rules/custom/…, rules/production/…
  intel/snapshot.bin   IP/CIDR/ASN sets + scores, expiry timestamps
manifest.sig           Ed25519 over manifest.json
```

Apply sequence in `waf-agent`:
1. verify signature
2. verify file hashes
3. `caddy validate`
4. `POST /load` over the Unix socket
5. synthetic probes per site (a benign request plus a canary attack must be blocked when the site is in blocking mode)
6. on failure, re-load the previous bundle and report

## 5. Failure behavior

| Failure | Behavior |
|---------|----------|
| Coraza error on a transaction | Reject with 503 (fail-closed) and emit an `inspection_error` event. A per-site, audited and time-boxed `fail_open_emergency` flag exists and is **off by default**. |
| Coraza cannot load rules at config apply | Caddy validation fails, the agent keeps the previous config, and an alert fires. |
| waf-proxy process crash | Docker `restart: unless-stopped`. The site is down while it restarts. **Traffic is never routed around the WAF.** With a single node, this is an outage, documented as such. |
| PostgreSQL down | Enforcement continues. The ingestor buffers (the spool grows, bounded). The dashboard is degraded. |
| Valkey down | Enforcement continues. Admin sessions are lost (re-login), and queues pause. |
| OpenSearch down / absent | No effect on enforcement. The ingestor skips that sink and records lag. |
| Learning engine down | No effect. No new candidates. |
| External feed unavailable | The last snapshot stays in force. Indicators keep their own expiry. The feed is marked stale. |
| Config update fails | Automatic rollback to the last known-good bundle. An alert fires. |
| Spool disk full | Events are dropped with a counter (`waf_events_dropped_total`) and enforcement continues. A Prometheus alert fires at 80% usage. |
