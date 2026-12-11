# 13 — Risk Register

| ID | Risk | Likelihood | Impact | Mitigation | Owner |
|----|------|-----------|--------|-----------|-------|
| R1 | The `coraza-caddy` connector lags Caddy/Coraza releases, or is abandoned | Medium | High | PoC go/no-go (ADR-0002). Keep the data-plane interface narrow (our modules depend on Caddy, not on the connector internals). Willing to vendor/maintain a fork (Apache-2.0 allows it). Fallbacks: HAProxy + coraza-spoa, NGINX + ModSecurity v3. | Arch |
| R2 | False positives block legitimate business traffic at go-live | High | High | Each site starts in **detection mode** for ≥ 2 weeks. Narrow exclusions. FP review queue. Staged switch to blocking per site. | WAF Eng |
| R3 | A single node gives no HA, so a proxy crash is a site outage | Medium | High | Documented. Restart policy, health monitoring, fast restore. Stage 2 adds a second node plus VRRP (keepalived, GPL, separate) or upstream LB. | Ops |
| R4 | Volumetric DDoS saturates the uplink | Medium | High | Out of scope on-prem. Document ISP RTBH/scrubbing. Optional CDN/scrubbing integration. | Network |
| R5 | Origin IP leakage enables bypass | Medium | High | Origin ACLs (mandatory), CT/DNS history audit, optional mTLS. | Network |
| R6 | Threat-feed poisoning or error blocks legitimate users | Low–Med | High | Reliability weights, corroboration, protected ranges, prefix caps, expiry, admin reversal. | Intel |
| R7 | Learning engine produces harmful rules | Medium | High | No automatic deployment. Replay + FP evaluation. Human approval. Post-deploy monitoring with auto-rollback. | ML |
| R8 | Feed terms forbid commercial use (e.g. Spamhaus) | Medium | Medium (Stage 2) | Per-source license field. Stage 2 license review gate. Sources can be disabled per tenant. | Legal/Arch |
| R9 | AGPL components (Grafana, k6, MinIO) are distributed with modifications | Low | Medium | Run unmodified as separate services. Do not bundle into the product image. Review gate in Stage 2. | Arch |
| R10 | OpenSearch resource use starves the WAF on a single host | Medium | Medium | Optional profile. Container memory limits. Default to PostgreSQL search. | Ops |
| R11 | Event storage growth (scanning storms) | High | Medium | Partition drop, aggregation, repetitive-event sampling, disk alerts, bounded spool. | Backend |
| R12 | Response-body inspection adds latency and memory | Medium | Medium | Off by default. Opt-in per site after a benchmark. | WAF Eng |
| R13 | Bundle signing key compromise | Low | Critical | File secret 0400 readable only by api, encrypted backups, rotation procedure, the agent pins the key. TPM/HSM in Stage 2. | Sec |
| R14 | Docker bypasses the host firewall, which exposes internal ports | Medium | High | Explicit bind IPs, `internal: true` networks, `DOCKER-USER` rules, an nmap check in every phase gate. | Ops |
| R15 | Scope creep and feature count over effectiveness | High | Medium | Phase gates with acceptance evidence. Effectiveness metrics before new features. | PM |
| R17 | Coraza + CRS CPU cost per request is higher than the sizing assumed, especially for JSON/large-argument bodies (dev measurement: +25 ms median per 0.5 KB JSON POST (34 fields) at PL1, saturation ~190 req/s on 4 shared vCPU; Linux VMs with a separate load generator, 2026-12-11: +17 ms p95, ~230 req/s on 4 vCPU, so the cost is not a Docker Desktop artefact) | High | High | Benchmark on reference Linux hardware before sizing (P0-09). Profile Coraza (pprof) on the JSON path. Per-site body and argument limits. Keep PL1 as default. Size CPU from measured cost per request. Benchmark NGINX + ModSecurity v3 with the same harness if Coraza remains insufficient. | Arch |
| R16 | Underestimated effort for the learning/AI features | High | Medium | They are Phase 6–7, after the core is proven. The core WAF delivers value without them. | PM |
