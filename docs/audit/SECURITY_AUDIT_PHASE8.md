# Security audit — Phase 8 (production hardening), 2026-12-15

Scope: the product as built at the end of Phase 8 (images `waf-teledata/*:phase8`), installed in the lab (`DAVIEL-waf-bench`, single node, lab overlay). Evidence: `docs/evidence/phase-8/2026-12-15/`.

The audit is internal, by the project, not by an independent third party. Tools are free and open source (licence inventory §4). Numbers come from runs recorded in the evidence; nothing here is estimated.

## 1. Result

| Check | Result | Open |
|---|---|---|
| Image vulnerabilities (Trivy 0.77.0, 5 images) | **0 CRITICAL**; 1 HIGH (no fix released, not reachable, accepted) | MEDIUM and LOW in Debian base packages, no fix released |
| Reachable Go vulnerabilities (govulncheck v1.11.0, 9 modules) | 0 new; 4 accepted with a reason (`go-jose` v3) | — |
| JavaScript dependencies (`npm audit`) | 0 (shipped and build-only) | — |
| Dashboard DAST (ZAP 2.17.1 full scan, active) | **0 High, 0 Medium, 0 Low** | 2 informational |
| WAF front DAST (ZAP baseline, passive) | **0 High, 0 Medium**; 3 Low on the lab origin's own responses | L-048 |
| Network exposure (all 65,535 TCP ports from another host) | Only 22, 80, 443 | — |

**No critical finding is open.**

## 2. Vulnerability scanning and fixes

**Before the fixes** (images `:phase7`):
- **`proxy` and `learning`:** HIGH findings in the Debian 12 distroless base:
  - glibc CVE-2026-136270 (privilege escalation in AT_SECURE programs; the images run no setuid program);
  - OpenSSL CVE-2026-84782 (DTLS; the services use Go's TLS, not OpenSSL).
- **Go dependencies:**
  - `golang.org/x/net` v0.58/v0.60 (two HIGH, denial of service);
  - `klauspost/compress` v1.20.1 (HIGH, zstd denial of service);
  - OpenTelemetry v1.46 (GO-2026-6974, reported as reachable);
  - `x/crypto` v0.57.

**Fixes:**
1. **Runtime bases moved to Debian 13** (`distroless/cc-debian13`, `static-debian13`, builder `golang:1.27.5-trixie`; all pinned by digest).
   - No rebuilt Debian 12 image existed, and the Debian 13 bases have no findings at HIGH or above.
   - On Debian 13, `libre2-11` links the Abseil shared libraries. Images now copy every library `libre2` links, taken from `ldd`, with their copyright files.
   - The first build lacked them. The proxy did not start, and the lab WAF was down for a few minutes until the Phase 7 image was put back.
2. **Modules raised:** `x/net` v0.64.0, `x/crypto` v0.60.0, `klauspost/compress` v1.20.2, OpenTelemetry v1.47.0; `vite` 6.4.6 (build tool).
3. **Regression.** The Phase 7 lab test passes on the new images (51/51, `regression-phase7-e2e.txt`).

**After** (`trivy-summary.txt`):

| Image | CRITICAL | HIGH | MEDIUM | LOW | UNKNOWN |
|---|---|---|---|---|---|
| agent | 0 | 0 | 0 | 0 | 0 |
| api | 0 | 0 | 0 | 0 | 0 |
| control | 0 | 0 | 0 | 0 | 0 |
| learning | 0 | 0 | 27 | 12 | 2 |
| proxy | 0 | 1 | 29 | 12 | 2 |

- **The remaining HIGH** is `github.com/go-jose/go-jose/v3` v3.0.5 (CVE-2026-116587; govulncheck GO-2026-6810 to 6813). No fixed version exists; v3 is end of life.
  - It is linked by Caddy's `caddypki` module through `smallstep/certificates` and `go.step.sm/crypto/jose`.
  - It parses untrusted JOSE input only in Caddy's ACME server (`acme_server`), which the bundle template never generates. The internal CA (`tls internal`) signs locally.
  - govulncheck's traces reach it only through interface calls (`io.ReadAll`), which is a conservative over-approximation.
  - Accepted in `docs/audit/accepted-vulnerabilities.txt` (L-049).
- **MEDIUM and LOW** are Debian 13 base packages (`gcc-14-base`, `libgcc-s1`, `libgomp1`, `libstdc++6`, `libc6`, `libssl3t64`) with no fix released.

**Ongoing.** CI now fails on any CRITICAL in the images and on any reachable Go vulnerability that is not accepted with a reason (`tests/phase8/vulncheck.sh`). Runbook §7 sets the review cadence.

## 3. Dynamic testing (ZAP)

- **Dashboard** (`zap-full-scan`: spider plus active scan of the unauthenticated surface: login, UI, every API route).
  - **First run:** two Low findings:
    - `Cross-Origin-Embedder-Policy` missing;
    - "Private IP disclosure", which was an example origin address in a form placeholder.
  - **Fixed:** `COEP: require-corp` added (every resource is same-origin), and the placeholder replaced. The final run has no findings at Low or above.
  - **Not covered:** authenticated pages and API calls, which the Phase 3 integration tests (CSRF, RBAC, RLS, audit) cover instead.
- **WAF front** (`zap-baseline`, passive).
  - The WAF's own responses (refusals, challenge, API schema errors) now carry `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`.
  - The three Low findings (HSTS, nosniff, CORP) are on the lab origin's plain-text responses, which the WAF passes through unchanged. That is the origin's policy (L-048).
  - An active scan of the front would mostly measure CRS (already tested with go-ftw in Phases 0–2).

## 4. Exposure and configuration review

- **Ports.**
  - From the load generator, all 65,535 TCP ports of the WAF host: only 22 (SSH), 80 and 443 answer.
  - The dashboard listens on `127.0.0.1:8443` only.
  - PostgreSQL, the Caddy admin API (a Unix socket) and the internal networks are not published.
  - The lab additionally restricts 80/443 to the load generator (non-persistent `DOCKER-USER` rules).
- **Containers.** Every service runs read-only, `no-new-privileges`, all capabilities dropped and a PID limit (`x-hardened`). Images are distroless, run as non-root and are pinned by digest.
- **Secrets.** File secrets, mounted per service. The signing key is mounted only into `api`; the learning engine and the data plane have no private key.
- **Data.**
  - Events are redacted at the source.
  - RLS is forced on every tenant table.
  - The audit log is hash-chained and insert-only.
  - Event retention now drops partitions after `EVENT_RETENTION_DAYS` (TD-20 closed).
- **Backups.** `.env` was not in the backup, so a lost host could not be rebuilt from the archive alone. Fixed; the drill (`restore-drill.txt`) restores the node from the archive only.

## 5. Not covered by this audit

- **Independent penetration test.** None was done; recommended before the first production site.
- **Authenticated DAST** of the dashboard: covered by integration tests, not by ZAP.
- **Host operating system hardening** of a customer's server (outside the product); see `reference-benchmark-host.md`.
- **Capacity on dedicated reference hardware.** Not measured: the lab is a shared, overcommitted hypervisor (R17). The figures in `load-failover.txt` are indicative only.
