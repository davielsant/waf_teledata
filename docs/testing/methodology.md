# Testing Methodology

Status: DRAFT — Phase 0

## 1. Environments

| Env | Purpose | Rule |
|-----|---------|------|
| `lab` | Docker Compose on a developer or lab host, with test origins (Juice Shop, WebGoat, crAPI, an echo server) on an internal network | Attack tooling **only** here |
| `staging` | A production-like VM, test domains, staging ACME CA | Same tests plus soak |
| `production` | Real sites | No attack testing without written authorization. Benign synthetic probes only. |

Never test against third-party systems without authorization.

## 2. Test layers

| Layer | Tooling | Gate |
|-------|---------|------|
| Unit | `go test -race`, `pytest`, `vitest` | Every PR |
| CRS regression | `go-ftw` with the CRS test corpus against our build | Every data-plane change. Pass rate ≥ the published Coraza baseline for that CRS version. |
| Attack corpus | Curated payload sets (SQLi, XSS, RCE, LFI/RFI, SSRF, SSTI, traversal, smuggling, oversized, encoded/obfuscated) | 100% of the "must-block" set is blocked at the site's configured PL |
| False positives | Legit corpus: recorded benign traffic from each protected app (redacted) plus a crawl of the sites in detection mode | FP rate tracked per site. The blocking switch requires FP ≤ the agreed threshold (default < 0.1% of requests). |
| DAST | OWASP ZAP against Juice Shop/WebGoat/crAPI behind the WAF, compared with no WAF | Detection delta reported |
| Smuggling / malformed | Raw-socket test client (custom Go) | Every case rejected or normalized, with no desync |
| Load / perf | k6: proxy-only, detection, blocking × PL1–4 × body sizes | Report p50/p95/p99, RPS, CPU, RSS. No invented numbers. |
| Resilience | Kill postgres/valkey/api/learning/opensearch, corrupt a bundle, fill the spool disk | Enforcement unaffected (or fail-closed where specified) |
| Security of the platform | ZAP on the dashboard, RBAC matrix, CSRF, cross-tenant negatives, `govulncheck`, Trivy/Grype, Syft SBOM | No open critical/high without an accepted exception |
| Exposure | nmap from outside, VPN and origin VLAN | Only the documented ports are reachable |

## 3. Evidence

Every gate run stores the tool version, config hash, raw output and a summary under `docs/evidence/phase-N/`. Claims in docs must point to evidence.
