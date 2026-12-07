# 07 — Technology Compatibility Report

Status: DRAFT — Phase 0. **Nothing below is a measured result yet.** These are engineering assessments that the PoC (`poc/coraza-caddy/`) must confirm or refute. The PoC records its results in `poc/coraza-caddy/RESULTS.md`.

## 1. Primary candidate: Caddy + coraza-caddy + Coraza v3 + CRS v4

| Aspect | Assessment | Must be verified by |
|--------|------------|---------------------|
| Integration model | `coraza-caddy` is an HTTP handler module (`coraza_waf`) compiled into Caddy with `xcaddy`. In-process, with no IPC overhead. | PoC build |
| Engine maturity | Coraza v3 is an OWASP production project, Go-native, with RE2 regexes (no catastrophic backtracking). CRS v4 lists Coraza as a supported engine. | PoC: CRS regression tests via `go-ftw` |
| Connector maintenance | **Main risk.** The connector has a smaller maintainer base and a slower release cadence than Coraza core. xcaddy builds can break on Go-module version drift between Caddy and Coraza dependencies. | Check commit/release activity, open issues, and the build against current Caddy + Coraza |
| SecLang coverage | Coraza implements most ModSecurity v2/v3 directives used by CRS. Some ModSecurity features are absent or differ (e.g. `@inspectFile`, Lua, some `ctl` actions). CRS core does not need them. | PoC: load the full CRS at PL1–PL4 without errors |
| Request body | JSON, XML, multipart and urlencoded processors. Body-limit enforcement. | PoC test cases |
| Response inspection | Supported, but it buffers response bodies. That adds latency and memory and conflicts with streaming. | Default **off**, opt-in per site. Measure. |
| WebSockets | The upgrade request is inspected. Frames are not (no WAF does this meaningfully with CRS). | PoC: a WS echo through the proxy |
| HTTP/2, HTTP/3 | Handled by Caddy before the handler chain, so Coraza sees a normalized request. | PoC: h2 + h3 attack requests are blocked equally |
| Atomic reload | Caddy `/load` swaps config atomically. Coraza WAF instances are rebuilt per config. Check for a memory spike on reload with the full CRS ×N sites. | PoC: reload loop, RSS measurement |
| Per-site policy | Each site route gets its own `coraza_waf` directives (mode, PL, exclusions). | PoC: two sites with different modes |
| Logging | Coraza audit log (JSON) plus our own event module. The connector's error-callback hooks give access to matched rules. | PoC |
| Performance | Expected order: low single-digit ms p50 overhead at PL1 for small requests. Grows with PL and body size. **Not measured; no number is claimed.** | k6 benchmarks: off / detection / blocking / PL1–PL4 |

### Go/No-Go criteria (ADR-0002)

GO if all hold:
1. Clean reproducible build from pinned versions.
2. Full CRS loads at PL1–PL4.
3. The `go-ftw` CRS regression pass rate is within the published Coraza baseline for that CRS version (known overrides documented).
4. The attack corpus is blocked over HTTP/1.1, h2 and h3.
5. 1,000 config reloads cause no crash and no unbounded memory growth.
6. Measured p95 overhead at PL1 is acceptable to the organization (target: under 10 ms on reference hardware for requests up to 16 KB).
7. The connector has had a commit/release within the last 12 months, and no unpatched critical CVE.

NO-GO triggers: evaluate the fallbacks below with the same test harness.

## 2. Fallback A: HAProxy + coraza-spoa

- HAProxy (GPLv2 with an exception for linking, used as a separate binary, so no copyleft impact on our code) sends requests over SPOE to `coraza-spoa` (Apache-2.0, OWASP).
- Pros: HAProxy is very mature at L4/L7 and rate limiting (stick tables).
- Cons: an extra process hop. SPOE body-size limits make large-body inspection harder. ACME needs an external client. Our custom modules would be Lua/SPOE instead of Go.

## 3. Fallback B: NGINX + ModSecurity v3 (libmodsecurity + ModSecurity-nginx)

- The most deployed CRS integration. Stewardship moved from Trustwave to OWASP (2024).
- Pros: proven in production at scale.
- Cons: C/C++ attack surface. Historically slow maintenance, so its current health must be checked. A dynamic module build is needed. Lua or njs for extensions.
- Note: `coraza-nginx` (C bindings) is **not** considered production-ready. It is excluded.

## 4. Other stack components

| Component | Compatibility notes |
|-----------|---------------------|
| Go | Must satisfy the max of Caddy's and Coraza's `go` directives. Built in Docker (`golang:<ver>-bookworm`), so developer workstations need no local Go. |
| PostgreSQL 17 | RLS, declarative partitioning, `citext`. No extensions with non-OSI licenses (TimescaleDB TSL features excluded). |
| Valkey 8 | Drop-in for the Redis 7.2 protocol. Go client `valkey-go` (Apache-2.0) or `go-redis` (BSD-2). |
| OpenSearch 2.x/3.x | Heavy (≥ 4 GB RAM recommended for the JVM heap). **Optional profile.** Not in the default install. |
| Prometheus | Caddy exposes native metrics. Our modules add `waf_*` metrics. |
| Grafana | **AGPLv3.** Fine to run unmodified as a separate optional service. Do not modify and redistribute it inside a commercial offering without AGPL compliance review. |
| scikit-learn | IsolationForest, DBSCAN/HDBSCAN, LOF. CPU-only. Fits on the same host for Stage 1 volumes. |
| Local LLM (optional) | `llama.cpp` (MIT) or Ollama (MIT) with an open-weights model. **The model license must be reviewed per model** (many are not OSI). Disabled by default. |
| Docker Engine | Apache-2.0 (Moby). Note: **Docker Desktop** (the Windows dev workstation) has commercial licensing terms for larger organizations. Production uses Docker Engine on Linux. |

## 5. Open questions for the organization (safe defaults chosen)

| Question | Default if no answer |
|----------|----------------------|
| Certificates: ACME public CA, or an internal CA / purchased certs? | ACME (Let's Encrypt) HTTP-01, with manual upload supported |
| Management access: an existing VPN, or WireGuard on the WAF host? | Separate mgmt VLAN plus WireGuard on a jump host. Never on the WAF's public NIC. |
| GeoIP source | DB-IP Lite (CC BY 4.0). MaxMind GeoLite2 is optional (requires an account and EULA acceptance by the org). |
| SIEM in use? | Syslog JSON export only, disabled until configured |
