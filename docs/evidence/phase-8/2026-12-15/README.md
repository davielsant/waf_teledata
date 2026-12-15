# Phase 8 evidence — Production hardening (2026-12-15)

Criteria: `docs/phase8/acceptance-criteria.md`. Audit report: `docs/audit/SECURITY_AUDIT_PHASE8.md`. Runbook: `docs/operations/runbook.md`.

Lab: `DAVIEL-waf-bench` (WAF host, single node) and `DAVIEL-waf-loadgen`, on a shared hypervisor. Figures are measured there and are indicative, not capacity numbers.

| File | What it shows |
|---|---|
| `restore-drill.txt` | **Restore drill: RTO 12.4 s, RPO 6.0 s (in the drill).** See the drill section below. |
| `trivy-summary.txt` | Trivy 0.77.0 on the 5 final images: **0 CRITICAL**; 1 HIGH (`go-jose` v3, no fix, not reachable, accepted); MEDIUM and LOW only in Debian base packages with no fix. |
| `govulncheck.txt` | govulncheck v1.11.0 on 9 modules: no vulnerability outside the accepted list (`docs/audit/accepted-vulnerabilities.txt`: the four `go-jose` v3 advisories). |
| `npm-audit.txt` | `npm audit`: 0, shipped dependencies and build tools alike. |
| `zap-summary.txt`, `zap-dashboard.md`, `zap-waf-front.md` | OWASP ZAP 2.17.1.<br>• Dashboard (full active scan): **0 High, 0 Medium, 0 Low**.<br>• WAF front (passive): **0 High, 0 Medium**; 3 Low on the lab origin's own responses (L-048). |
| `exposure.txt` | All 65,535 TCP ports of the WAF host scanned from the load generator: only 22, 80, 443. The dashboard listens on loopback only. |
| `load-failover.txt` | **k6 load (40 legitimate req/s + 2 attacks/s for 420 s) while services are stopped.** See the load section below. |
| `integration-tests.txt` | `tests/phase2/db-test.sh` (PostgreSQL 17, migrations up/down/up including `000006_retention`): **44 tests PASS**, including `TestRetentionDropsOldPartitions`. |
| `regression-phase7-e2e.txt` | The Phase 7 lab test on the hardened Debian 13 / `libre2-11` images: **51/51**. |

**Restore drill (`restore-drill.txt`):**
- backup of the live lab, then 5 writes after it;
- `docker compose down -v` (every container, network and volume), and `secrets/` and `.env` moved away;
- restore from the archive alone; the RTO runs until the same bundle is applied, a site is served, an attack is refused and the dashboard answers;
- the data stored before the backup is identical, and the post-backup writes are absent;
- afterwards the audit chain verifies through the dashboard.

**Load and failure test (`load-failover.txt`):**
- **Control plane stopped for 2 minutes, back, agent restarted:** 12,000 legitimate requests and 600 attacks with **0 unexpected results**. Served p95 11.1–12.5 ms in every window.
- **Events:** all 240 events from the outage were stored afterwards (spooled while the database was down).
- **`waf-proxy` restart:** 239 refused connections, about **5.2 s without service** (single node, L-047). Nothing passed uninspected.

## Notes

- **Restore drill.** The first attempt failed, which is what a drill is for:
  - `restore.sh` needed `.env` before restoring it;
  - restoring over a freshly migrated database hit partition-constraint errors that `pg_restore` ignored.

  Both were fixed before the recorded run: the configuration is restored first, then the database before any other service starts, with `--exit-on-error`. The lab was recovered with the fixed script, and the drill was run again from the start.
- **Load test.**
  - **First run:** the failure-injection script and k6 counted time from different starts (k6 starts its clock only after its container is up), so the proxy-restart outage was attributed to the agent-restart window.
  - **Fix:** both now count from a shared `START`, on NTP-synchronised hosts. The recorded run is the aligned one.
- **Proxy outage measurement.** The proxy is restarted with `docker restart`. The outage is the time the container takes to stop and start, plus the agent re-applying the bundle (the proxy starts fail-closed).
- **Phase 7 test repeatability.** It was made re-runnable: per-run test networks, room in the hourly limit, earlier attackers set aside. The product behaved correctly in every intermediate run; the changes are to the test.
- **Debian 13 images.** Their first build lacked the Abseil libraries `libre2-11` needs. The proxy did not start, and the lab WAF was down for a few minutes until the Phase 7 images were put back. Fixed, and recorded in the audit.
