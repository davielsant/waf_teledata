# 05 — Database Schema (PostgreSQL 17)

Status: DRAFT — Phase 0. This is a design. It becomes migrations in Phase 1/3 (tooling: `golang-migrate`, MIT), and it has **not been executed yet**.

## 1. Conventions

- PKs are `uuid` (UUIDv7, generated in the application) for time-ordered inserts.
- Every tenant-owned table has `org_id uuid NOT NULL REFERENCES organizations(id)` and an RLS policy.
- `created_at timestamptz NOT NULL DEFAULT now()`, plus `updated_at` where the row is mutable.
- Soft delete uses `deleted_at` for configuration entities. Events are immutable.
- Configuration entities are versioned with append-only `*_versions` tables.

## 2. Tenant isolation

```sql
-- every request: api sets the tenant inside a transaction
SET LOCAL app.org_id = '<uuid from authenticated session>';

ALTER TABLE sites ENABLE ROW LEVEL SECURITY;
ALTER TABLE sites FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON sites
  USING (org_id = current_setting('app.org_id')::uuid)
  WITH CHECK (org_id = current_setting('app.org_id')::uuid);
```

DB roles:

| Role | Rights |
|------|--------|
| `waf_owner` | Migrations only. It owns the tables and is never used by services. |
| `waf_api` | DML on config/audit tables. Subject to RLS (not `BYPASSRLS`). |
| `waf_ingestor` | INSERT on `security_events`, `event_aggregates`. SELECT on `sites`/`domains` for lookup. |
| `waf_intel` | DML on `threat_*`, `feed_*`. |
| `waf_learning` | SELECT on events and aggregates. DML on `learning_jobs`, `candidate_rules`, `candidate_rule_tests`, `analysis_*`. **No access** to `rule_versions`, `rule_deployments`, `users` or `audit_log` writes. |
| `waf_readonly` | Reporting and backups verification. |

Platform-scope tables (`organizations`, global feed definitions) are managed by a `platform_admin` path that is audited separately.

## 3. Entities (DDL sketch)

```sql
-- Identity & access ---------------------------------------------------------
organizations(id, name, slug UNIQUE, status, quotas jsonb, created_at)
users(id, org_id, email CITEXT, display_name, password_hash /*argon2id*/,
      mfa_totp_secret_enc bytea, status, last_login_at, failed_logins int,
      locked_until, created_at, UNIQUE(org_id,email))
webauthn_credentials(id, org_id, user_id, credential_id bytea, public_key bytea, sign_count, created_at)
roles(id, org_id NULL /*NULL = built-in*/, name, permissions text[])
user_roles(org_id, user_id, role_id, scope_site_id NULL, PRIMARY KEY(user_id, role_id, scope_site_id))
api_tokens(id, org_id, user_id, name, token_hash, scopes text[], expires_at, last_used_at, revoked_at)
sessions -> Valkey (not Postgres); session revocation list mirrored to Postgres

-- Sites & proxy -------------------------------------------------------------
sites(id, org_id, name, status, policy_id, created_at, updated_at, deleted_at)
domains(id, org_id, site_id, hostname CITEXT UNIQUE, is_wildcard, tls_mode /*acme_http|acme_dns|manual*/,
        cert_ref, hsts jsonb, http3 bool)
origin_pools(id, org_id, site_id, lb_policy, health_check jsonb, max_conns, timeouts jsonb)
origin_servers(id, org_id, pool_id, address /*IP or hostname*/, port, scheme, tls_verify bool,
               ca_ref, client_cert_ref /*mTLS*/, weight, enabled)
header_policies(id, org_id, site_id, request_set jsonb, response_set jsonb, remove jsonb)

-- Security policy & rules ---------------------------------------------------
security_policies(id, org_id, name, waf_mode /*off|detection|blocking*/, paranoia_level smallint,
                  inbound_threshold int, outbound_threshold int, response_inspection bool,
                  fail_open_emergency_until timestamptz NULL, rate_limits jsonb, bot jsonb, api jsonb)
rule_sets(id, org_id NULL, kind /*official|custom|generated*/, name, source_version, checksum)
rules(id, org_id, rule_set_id, seclang_id int, title, description, current_version_id)
rule_versions(id, org_id, rule_id, version int, seclang text, author_kind /*human|learning*/,
              author_id, state /*draft|testing|approved|production|retired*/, created_at, UNIQUE(rule_id,version))
rule_exclusions(id, org_id, site_id, rule_id_or_tag, target /*ARGS:foo, REQUEST_URI prefix*/,
                reason, ticket, expires_at, created_by)
rule_deployments(id, org_id, rule_version_id, bundle_version_id, deployed_by, deployed_at,
                 rolled_back_at, rollback_reason)
rule_stats_daily(org_id, site_id, rule_id, day, hits, blocks, suspected_fp, PRIMARY KEY(...))

-- Config distribution -------------------------------------------------------
config_versions(id, org_id, version bigint, parent_id, manifest jsonb, bundle_sha256, signature bytea,
                state /*built|applied|failed|rolled_back*/, created_by, created_at)
waf_nodes(id, org_id NULL, name, agent_pubkey, last_seen_at, applied_version_id, status)
node_apply_log(id, node_id, config_version_id, result, detail jsonb, ts)

-- Threat intelligence -------------------------------------------------------
intel_sources(id, org_id NULL, name, kind /*feed|manual|misp|internal*/, url, license_terms,
              reliability numeric(3,2), enabled, schedule, last_success_at, last_error)
threat_indicators(id, org_id NULL /*NULL = shared*/, type /*ip|cidr|asn|domain|url|ua|ja4|hash*/,
                  value text, value_cidr cidr NULL, score numeric(5,2), confidence numeric(3,2),
                  first_seen, last_seen, expires_at, tags text[], status /*active|expired|allowlisted*/,
                  UNIQUE(org_id,type,value))
indicator_sightings(id, indicator_id, source_id, observed_at, raw_ref, confidence)  -- provenance
ip_reputation(org_id, ip inet, score, reasons jsonb, block_until, updated_at, PRIMARY KEY(org_id, ip))
asn_info(asn, name, country, kind /*isp|hosting|edu|gov*/, updated_at)
allowlists(id, org_id, type, value, reason, expires_at, created_by)  -- e.g., verified crawlers, monitors

-- Events & analytics --------------------------------------------------------
security_events(id, org_id, site_id, ts, request_id, src_ip inet, asn, country, method, uri_norm,
                status smallint, action, engine, rule_ids int[], category, severity, anomaly_score,
                bot_score real, detail jsonb) PARTITION BY RANGE (ts)   -- daily partitions, retention job
event_aggregates_1m(org_id, site_id, bucket, dim_kind, dim_value, requests, blocked, PRIMARY KEY(...))
request_metrics_1m(org_id, site_id, bucket, requests, allowed, blocked, rate_limited,
                   p50_waf_ms, p95_waf_ms, p50_origin_ms, p95_origin_ms)
false_positive_reports(id, org_id, event_id, reported_by, verdict, notes, created_at)

-- Automated response --------------------------------------------------------
response_actions(id, org_id, site_id NULL, action /*monitor|alert|rate_limit|challenge|block_temp|block_perm|rule_temp*/,
                 target_type, target_value, reason, evidence jsonb, trigger, confidence,
                 scope, created_at, expires_at, revoked_at, revoked_by, requires_approval bool,
                 approved_by NULL)
response_limits(org_id, max_auto_blocks_per_hour, max_prefix_len_v4 /*e.g. /24*/, max_prefix_len_v6,
                protected_ranges cidr[])

-- Learning ------------------------------------------------------------------
learning_jobs(id, org_id, kind, params jsonb, state, started_at, finished_at, error)
baselines(id, org_id, site_id, endpoint_pattern, metric, model jsonb, window, updated_at)
candidate_rules(id, org_id, job_id, seclang text, rationale text, evidence jsonb,
                fp_risk text, confidence numeric, est_cost_us numeric, state, created_at)
candidate_rule_tests(id, candidate_id, kind /*attack|legit|replay*/, input_ref, expected, result, ts)
approvals(id, org_id, object_type, object_id, requested_by, decided_by, decision, reason, decided_at)

-- Audit ---------------------------------------------------------------------
audit_log(id, org_id, ts, actor_type, actor_id, action, object_type, object_id,
          before jsonb, after jsonb, ip inet, user_agent, request_id,
          prev_hash bytea, hash bytea)   -- hash chain; INSERT-only role, no UPDATE/DELETE grants
```

## 4. Volume and retention (initial defaults)

| Table | Retention | Note |
|-------|-----------|------|
| `security_events` | 90 days hot | A partition-drop job. Export to cold storage before drop is optional. |
| `event_aggregates_1m` | 13 months | Rolled to 1h after 30 days. |
| `audit_log` | ≥ 1 year (configurable, never auto-pruned in Stage 1) | |
| `threat_indicators` | until `expires_at` + 30 days | History is kept in `indicator_sightings`. |
