# 04 — Data Flow

Status: DRAFT — Phase 0

## 1. Request path (hot path, data plane only)

```
client ──TLS──▶ waf-proxy
  1. TLS handshake (SNI → site config)               reject unknown SNI/Host with 421/close
  2. assign request_id (UUIDv7)
  3. waf_intel:   src IP / CIDR / ASN in snapshot?    block (403) | tag score
  4. waf_ratelimit: IP / session / endpoint buckets   429 | tag
  5. waf_bot:     bot score, verified crawler?        tag | challenge (Phase 7)
  6. coraza:      phase 1 headers → phase 2 body      anomaly score ≥ threshold → 403
                  (DetectionOnly: log, do not block)
  7. reverse_proxy → origin (health-checked pool, timeouts, conn limits)
  8. coraza phase 3/4 (response inspection, opt-in per site; costs latency)
  9. waf_events: build a redacted event → append to spool (non-blocking channel)
```

**No step makes a network call off the WAF host**, except step 7 to the origin.

## 2. Event path

```
waf-proxy ──NDJSON──▶ /var/lib/waf/spool/events-YYYYMMDDHH.ndjson (rotate 256MB / 1h, keep N)
                         │
                   ingestor (tail with checkpoints)
                         ├─▶ PostgreSQL security_events (partitioned daily)
                         ├─▶ aggregates (per minute: site, category, rule, IP, country, ASN)
                         ├─▶ Valkey pub/sub ─▶ api SSE ─▶ dashboard live view
                         └─▶ optional sinks: OpenSearch · syslog (RFC5424/JSON) · webhook · Wazuh
```

Event schema (v1, abridged):

```json
{
  "schema": "waf.event.v1",
  "ts": "2026-12-07T15:00:00.123Z",
  "org_id": "…", "site_id": "…", "domain": "shop.example.org",
  "request_id": "0193…", "src_ip": "203.0.113.7", "asn": 64500, "country": "XX",
  "method": "POST", "uri_norm": "/api/v1/login", "status": 403,
  "action": "block", "engine": "coraza", "mode": "blocking",
  "rule_ids": [942100, 949110], "category": "sqli", "severity": "critical",
  "anomaly_score": 15, "paranoia_level": 1,
  "matched_data_redacted": "…' or 1=1--", "ua_hash": "…", "bot_score": 0.82,
  "latency_ms": {"waf": 1.4, "origin": 38.0}
}
```

Redaction rules (configurable per site):
- Never log `Authorization`, `Cookie`, `Set-Cookie` values, or body fields matching `password|passwd|token|secret|card|cvv|ssn` (key-name match).
- Truncate matched data to 128 bytes.
- Hash the query string by default and keep the raw value only for parameters that matched a rule.

## 3. Configuration path

```
admin ─▶ api (validate, RBAC, audit) ─▶ PostgreSQL config_versions
                                     ─▶ bundle builder → sign (Ed25519 key, file-mounted secret)
waf-agent ◀─ poll /v1/agent/bundles/latest (mTLS on ctrl net)
waf-agent: verify → validate → apply → probe → report (or rollback)
```

## 4. Threat-intel path

```
feeds (HTTPS) ─▶ intel-worker: fetch → validate → normalize → dedup → score → upsert threat_indicators
             ─▶ snapshot builder (only indicators with confidence ≥ policy and not expired)
             ─▶ next bundle (or intel-only fast-path bundle, still signed)
```

Rule: a single source below the reliability threshold can raise a score but **cannot** produce a block entry. A block entry needs either a high-reliability source or corroboration from two or more sources (see the threat model, T-POI-1).

## 5. Learning path

```
security_events + request telemetry (already redacted)
   ─▶ learning: normalize → feature extraction → baselines / anomaly / clustering
   ─▶ candidate_rules (SecLang text + evidence + tests)
   ─▶ replay harness (Coraza in a sandbox container, historic sample + legit corpus)
   ─▶ metrics (TP/FP estimates, CPU cost) ─▶ api: "Generated Rules" review queue
   ─▶ human approval (2-person rule configurable) ─▶ rule_versions ─▶ bundle
   ─▶ post-deploy monitoring ─▶ automatic rollback if FP threshold is exceeded
```

The learning service has **no** permission to write `rule_versions`, `rule_deployments` or bundles (DB grants plus API RBAC).
