# 11 — Development Roadmap

Each phase ends with a Git tag (`phase-N-complete`) and an acceptance review. A phase does not start until the previous phase's criteria pass, with evidence committed under `docs/evidence/phase-N/`.

| Phase | Scope | Key acceptance evidence |
|-------|-------|-------------------------|
| **0 Architecture & validation** | This document set, ADRs, repo skeleton, Coraza-Caddy PoC, license verification, test methodology | See `12-phase0-acceptance-criteria.md` |
| **1 Reverse proxy** | xcaddy image, compose, bootstrap fail-closed config, multi-domain routing, ACME (staging CA in the lab), health checks, mgmt isolation, `waf-agent` bundle apply/rollback (static bundle) | 2+ test domains reach their origins. Origins are unreachable except from the WAF (scan evidence). Rollback demo. Admin ports absent from the public interface (nmap). |
| **2 Operational WAF** | Coraza + CRS, detection/blocking per site, PL per site, exclusions, event module, spool, ingestor | go-ftw CRS run. Juice Shop + attack corpus blocked. FP baseline on legit corpus. Benchmarks: off / detect / block / PL1–4. |
| **3 Dashboard** | AuthN + MFA, RBAC, site/policy/rule CRUD, overview, event search, audit | Auth tests, CSRF/XSS tests, RBAC matrix tests, audit hash-chain verification |
| **4 Threat intel** | DB, connectors (abuse.ch, Spamhaus DROP subject to terms, Tor, crawler ranges), scoring, expiry, snapshot into bundle | Feed outage test (enforcement unaffected), corroboration rule test, expiry test |
| **5 Behavioral** | Rate limits, baselines, brute-force/stuffing detection, bot scoring, verified crawlers | k6 scenarios with expected triggers. Crawler allowlist test. |
| **6 Continuous learning** | Pipelines, clustering, candidate SecLang, replay harness, FP evaluation, approval workflow, versioning, rollback | A generated rule cannot reach production without approval (negative test). Replay metrics are reproducible. |
| **7 Advanced protection** | API security (OpenAPI import, schema validation), challenges, advanced response engine, optional local LLM | Schema-violation tests. Response-limit tests (cannot block more than /24 automatically, etc.). |
| **8 Production hardening** | Security audit, ZAP scans, load + failover tests, backup/restore drill, vuln scanning, ops docs | A restore drill with a measured RTO/RPO. A scan report with no open criticals. |
| **9 Commercial readiness** | Tenant isolation validation, org management, delegated admin, multi-node agents, usage metering | Cross-tenant negative test suite. Two-node config sync. |

Rough effort (indicative, 1–2 engineers): P0 1–2 wk · P1 2–3 wk · P2 3–4 wk · P3 4–6 wk · P4 3 wk · P5 4 wk · P6 6–8 wk · P7 4–6 wk · P8 3–4 wk · P9 6+ wk.
