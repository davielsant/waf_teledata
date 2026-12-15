# Phase 8 — Production hardening: acceptance criteria

Roadmap scope (doc 11): security audit, ZAP scans, load and failover tests, a backup/restore drill, vulnerability scanning, operations docs. Required evidence:
- a restore drill with a measured RTO and RPO;
- a scan report with no open criticals.

Evidence: `docs/evidence/phase-8/2026-12-15/`. Audit report: `docs/audit/SECURITY_AUDIT_PHASE8.md`. Runbook: `docs/operations/runbook.md`.

| ID | Criterion | Evidence | Status |
|----|-----------|----------|--------|
| P8-01 | **Restore drill with measured RTO and RPO:**<br>• backup, then writes after it;<br>• total loss of the node's containers, volumes, `secrets/` and `.env`;<br>• restore from the archive alone;<br>• the same bundle applied, a site served, an attack refused, the dashboard API up, the stored data identical;<br>• post-backup writes absent (the RPO's cost) | `restore-drill.txt`: **RTO 12.4 s** (images present), **RPO 6.0 s** in the drill (= the backup interval in operation; hourly in the runbook); data identical, audit chain verifies | ☑ |
| P8-02 | **Scan report with no open criticals:**<br>• Trivy on every image: 0 CRITICAL;<br>• govulncheck on every module: reachable vulnerabilities fixed or accepted with a reason;<br>• `npm audit`: 0;<br>• ZAP on the dashboard (active) and on the WAF front (passive): no High | `trivy-summary.txt`, `govulncheck.txt`, `npm-audit.txt`, `zap-summary.txt`; `docs/audit/SECURITY_AUDIT_PHASE8.md` | ☑ |
| P8-03 | **Vulnerabilities fixed where a fix exists:**<br>• runtime bases moved to Debian 13 (glibc and OpenSSL HIGH findings);<br>• `x/net`, `x/crypto`, `klauspost/compress` and OpenTelemetry raised;<br>• `vite` 6.4.6;<br>• the remaining HIGH (`go-jose` v3, no fix) accepted with the reason it is not reachable | `SECURITY_AUDIT_PHASE8.md` §2; `docs/audit/accepted-vulnerabilities.txt` | ☑ |
| P8-04 | **CI gates:**<br>• Trivy fails on any CRITICAL in the images;<br>• govulncheck fails on any vulnerability not accepted with a reason | `.github/workflows/ci.yml` (`vulncheck`, images job); CI run 49677054448 (both green) | ☑ |
| P8-05 | **Exposure:**<br>• from another machine only 22, 80 and 443 answer (all 65,535 TCP ports scanned);<br>• the dashboard listens on loopback only;<br>• PostgreSQL and the Caddy admin API are not published | `exposure.txt` | ☑ |
| P8-06 | **Load and failure test (single node):**<br>• legitimate traffic served and attacks refused, with no unexpected status, while the whole control plane is stopped for 2 minutes, when it comes back and when `waf-agent` restarts;<br>• events of the outage ingested afterwards;<br>• the `waf-proxy` restart outage measured | `load-failover.txt`: 0 unexpected results in 12,000 legitimate requests and 600 attacks during the outage, recovery and agent restart; 240/240 outage events stored; proxy restart about 5.2 s without service (refused connections) | ☑ |
| P8-07 | **Event retention (TD-20):** daily partitions older than `EVENT_RETENTION_DAYS` (default 90) dropped; old rows in the catch-all partition deleted; the ingestor cannot drop partitions directly | `ingest` `TestRetentionDropsOldPartitions` | ☑ |
| P8-08 | **Regression on the hardened images:** the Phase 7 lab test passes on the Debian 13 / `libre2-11` images | `regression-phase7-e2e.txt` (51/51) | ☑ |
| P8-09 | **Operations documentation:** health, backups and schedule, restore, upgrades and rollback, key rotation, incidents, vulnerability management | `docs/operations/runbook.md` | ☑ |
| P8-10 | CI green on the phase's commit | CI run 49677054448 green (15/15 jobs, including the new `vulncheck` job and the Trivy CRITICAL gate in `images`) on commit 85b6c4a | ☑ |

## Defects and issues found while building and testing Phase 8 (fixed unless stated)

| Defect | Found by | Fix |
|---|---|---|
| HIGH glibc (CVE-2026-136270) and OpenSSL (CVE-2026-84782) findings in the Debian 12 distroless base. No rebuilt Debian 12 image existed. | Trivy | Runtime bases moved to Debian 13 (0 findings at HIGH or above) |
| **On Debian 13 the proxy and the learning engine did not start:** `libre2-11` links Abseil shared libraries absent from distroless. The lab WAF was down until the Phase 7 images were put back (minutes). | First start of the Phase 8 images | The image copies every library `libre2` links (from `ldd`) with its copyright file. Verified in the lab. |
| HIGH `golang.org/x/net` (2), `klauspost/compress`; reachable OpenTelemetry finding (GO-2026-6974) | Trivy, govulncheck | Modules raised to fixed versions |
| Backups did not include `.env` (addresses, ACME, trusted proxies): a lost host could not be rebuilt from the archive alone | Drill design | `backup.sh` and `restore.sh` include `.env` |
| The Phase 7 lab test was not re-runnable within an hour: earlier runs' blocks, events and hourly budget changed its result (the product behaved correctly each time) | Regression runs | Per-run test networks, this run's events and actions only, room for the hourly limit, earlier attackers set aside |
| `restore.sh` ran `docker compose` before restoring `.env`: on a lost host it stopped at "PUBLIC_IP is missing" | Restore drill (first attempt) | Configuration restored first |
| `restore.sh` restored the dump with `--clean` over a freshly migrated database: 9 errors on event partitions, ignored by `pg_restore` (an unreliable restore that looked successful) | Restore drill (second attempt) | The database is restored before any other service starts (schema replaced, `--exit-on-error`); every service is stopped first |
| The first load test attributed the proxy-restart outage to the agent restart (the two machines counted time from different starts) | First load run (k6 thresholds crossed) | Shared `START` epoch on NTP-synchronised hosts; recorded run aligned |
| The dashboard lacked `Cross-Origin-Embedder-Policy`; the WAF's own refusals lacked `X-Content-Type-Options` and `Cache-Control: no-store`; a form placeholder showed a private address | ZAP | Headers added, placeholder replaced (ZAP dashboard: 0 Low) |
