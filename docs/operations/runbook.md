# Operations runbook (Stage 1, single node)

Day-to-day operation of an installed node: what to check, how to back up and restore, upgrade, rotate keys and respond to incidents. Commands run in `deploy/` as the deployment user; add `-f lab/compose.lab.yaml` only in the lab. Installation and configuration: `deploy-data-plane.md`. Measured figures (restore time, failure behaviour, load) are in `docs/evidence/phase-8/`.

## 1. Health

```bash
docker compose ps                         # every service "healthy" (postgres, ingestor, api, intel-worker, learning, waf-agent, waf-proxy)
docker compose logs --since 1h waf-agent  # bundle applied / rolled back, probe results
```

- **Dashboard → Overview:**
  - the bundle in force (`current`) equals the last publication;
  - events are arriving.
- **Threat intelligence page:**
  - the snapshot applied by the node equals the latest one;
  - feeds have a recent `last_success_at`.
- **The data plane serves on its own** (ADR-0001). If `api`, `postgres`, `ingestor`, `learning` or `intel-worker` stop:
  - traffic is still inspected with the last bundle;
  - events accumulate in the `spool` volume (bounded) and are ingested when the control plane returns.

  Measured in `docs/evidence/phase-8/`: no request failed and no event was lost. It is an incident only if it lasts long enough to fill the spool.
- **If `waf-proxy` restarts,** requests fail until it is healthy and `waf-agent` has re-applied the bundle. A single node has no redundancy (L-047). The measured outage is in the evidence.

## 2. Backups

```bash
bash scripts/backup.sh     # backups/waf-backup-<UTC>.tar.gz (+ .sha256), mode 0600
```

- **What a backup contains:**
  - PostgreSQL (logical dump);
  - bundles (releases, state, intel snapshot);
  - Caddy data (certificates, ACME account);
  - `secrets/` (signing key pair, database passwords, MFA key) and `.env`.

  It contains the signing key: **encrypt it and store it off-host**.
- **Schedule.** RPO equals the backup interval. Hourly backups mean at most one hour of events, audit records and dashboard changes lost:

  ```cron
  17 * * * * cd /opt/waf/deploy && bash scripts/backup.sh >> backups/backup.log 2>&1 && find backups -name 'waf-backup-*' -mtime +7 -delete
  ```

- **Test the restore** at least every quarter, on a spare host, with `tests/phase8/restore-drill.sh`.

## 3. Restore (host lost, or data destroyed)

1. Install Docker Engine and Compose v2. Check out the same release (tag) of this repository.
2. Build the images: `docker compose build`. The drill measured the restore without the build, which needs network access and several minutes.
3. Restore from the archive alone. `secrets/` and `.env` come from the archive:

   ```bash
   bash scripts/restore.sh backups/waf-backup-<UTC>.tar.gz
   ```

4. **Verify:**
   - `docker compose ps` is all healthy;
   - Dashboard → Overview shows the same bundle;
   - a test request is served and a test attack refused;
   - Audit → Verify chain is OK.
5. Anything written after the backup is lost (RPO). Publish again if sites were changed after it.

The restore verifies the checksums first. The proxy starts fail-closed and serves only once `waf-agent` has re-verified and applied the restored bundle.

## 4. Upgrades

1. Read the release notes and `docs/KNOWN_LIMITATIONS.md`. Take a backup.
2. Run `bash scripts/upgrade-roles.sh`. It creates database roles added by later phases, idempotently.
   - From Phase 10 stage 6 PostgreSQL accepts TLS only (ADR-0020): run `bash scripts/pg-tls.sh` once before `up` (it creates `secrets/pg_ca.crt`, `pg_server.crt`, `pg_server.key`; fresh installs get them from `install.sh`). Every service then connects with `verify-full`; the superuser is reachable only through `docker compose exec postgres`.
   - From Phase 10 stage 4 the proxy needs `secrets/challenge_key`: create it once with `openssl rand -hex 32 > secrets/challenge_key && chmod 644 secrets/challenge_key` (fresh installs get it from `install.sh`). Additional nodes need a copy of the same file (§5).
3. Run `docker compose build && docker compose up -d`. `migrate` applies the new migrations once.
4. Check health (§1). Then publish from the dashboard so the bundle is rendered by the new version.

**Rollback.** Start the previous images (`WAF_*_IMAGE=...:<previous>`), or restore the backup taken in step 1 if a migration must be undone.

## 5. Keys and credentials

- **Bundle signing key** (`secrets/bundle.key`, `bundle.pub`).
  - **Rotation:** generate a new pair, place `bundle.pub`, restart `waf-agent`, then restart `api` with the new `bundle.key` and publish.
  - **During rotation the agent refuses bundles signed with the other key:** it keeps the bundle in force (fail closed), so rotate in a maintenance window.
- **Database passwords** (`secrets/pg_*_password`). Change them in PostgreSQL (`ALTER ROLE ... PASSWORD`), update the file, restart the service using it.
- **Challenge key** (`secrets/challenge_key`, Phase 10 stage 4): signs browser challenges and clearance cookies. Every node must have the same file, or a client cleared on one node is challenged again on another.
  - **Rotation without re-challenging everyone:** put the new key on the first line and the old one on the second (`{ openssl rand -hex 32; head -1 secrets/challenge_key; } > k && mv k secrets/challenge_key`), copy the file to every node, restart `waf-proxy` on each. After the clearance lifetime (`ttl_minutes`, default 30) remove the second line and restart again.
- **Database TLS certificate** (`secrets/pg_server.crt`, CA `pg_ca.crt`, ten years by default): `RENEW=1 bash scripts/pg-tls.sh`, then `docker compose up -d --force-recreate postgres`. Keep `secrets/pg_ca.key` with the backups; without it a new CA (and a restart of every service) is needed.
- **Security keys** (Phase 10 stage 6): users add and remove their own keys under My account. The relying party is `WEBAUTHN_RP_ID` (default `localhost`, matching the SSH tunnel); if the dashboard moves to another host name, set it and `WEBAUTHN_ORIGINS` before users enrol keys there (keys are bound to the name).
- **Node tokens** (Phase 9): no expiry. Rotate by enrolling a new node entry, replacing `secrets/node_token` on the node, restarting its `waf-agent`, and disabling the old entry.
- **Dashboard users.** An administrator disables a user, or re-creates the account (L-028). Sessions expire after 30 minutes idle or 12 hours.

## 6. Incidents

| Situation | Action |
|---|---|
| A legitimate request is blocked | Events → open it → Report false positive. Then add a narrow exclusion in the site (rule + target + path; never a whole category), or approve the learning engine's exclusion candidate. Publish. |
| A site must not be filtered for a while | Set the site to `detect` (inspection continues, nothing blocked) or `maintenance` (503). There is no unfiltered pass-through by design (ADR-0004). |
| Attack in progress | Dashboard → Threat intelligence → manual block (address or prefix, with expiry). Automatic response in `enforce` mode handles bursts within its limits. Watch Automatic response for pending actions. |
| A bad automatic block | Automatic response → Revoke (immediate; not re-proposed for one block period). Add the range to the protected ranges if it must never be blocked. |
| A generated rule misbehaves | Learning → Generated rules → Roll back (publishes at once). |
| A generated rule is in shadow (Phase 10 stage 5) | Learning → Generated rules → "Observed in traffic". Exclusion: promote only if it would unblock real requests and shows no attack-like traffic at its target. Virtual patch: "would newly block" from sources not flagged elsewhere are possible false positives. Promote with a reason (publishes at once). |
| An exclusion was retired automatically | Attack-like requests reached its target from several sources (audit: `learning.rule.auto_rollback`). Look at those events before approving a new candidate for the same target; the false positive is refused again meanwhile. |
| Bundle refused or rolled back | `docker compose logs waf-agent` shows the failing probe. The node keeps the last good bundle. Fix the configuration and publish again. |
| Database or dashboard down | Traffic keeps being inspected (§1). Restore the service, or restore from backup (§3). |
| A customer must be stopped (abuse, unpaid) | Platform → Suspend (with a reason), then Publish: sessions end at once, its sites leave the nodes with the publication. Reactivate and publish to restore. |
| A user lost their password or second factor | Users → Reset password and/or Reset second factors (with a reason). Every session of the user ends; the temporary password is shown once; the user enrols a factor again at the next sign-in. An administrator cannot reset their own account: ask another administrator. |
| Many failed logins from one address | 30 attempts in 5 minutes per address are refused (429), counted in PostgreSQL for every API instance; accounts lock after repeated failures. `docker compose exec postgres psql -U postgres -d waf -c 'select * from login_throttle'` shows the counts. |
| A node is lost or its token leaked | Platform → Nodes → Disable (the token stops working at once), then enrol a replacement. A disabled node keeps serving its last bundle until stopped. |
| A node holding the shared address fails (Phase 10 stage 7) | keepalived moves the address to a healthy node within seconds; nothing to do at once. Repair the node; it does not take the address back (`nopreempt`). `docker compose logs keepalived` on each node shows who holds it. |
| Planned maintenance of a node with the shared address | `docker compose stop keepalived` on that node first (the address moves at once), then restart or upgrade its proxy, then `docker compose start keepalived`. |
| A customer needs its own node | Enrol a node in a new pool (Platform → Nodes, pool name), start it, place the organization on that pool, publish, and point the customer's DNS at the node. Back: set the pool to empty (shared) and publish; the dedicated node then serves nothing. |
| Disk filling | `docker system df`. Event retention (`EVENT_RETENTION_DAYS`, default 90) drops old partitions daily. Check the `spool` volume if the ingestor is down. |

## 7. Vulnerability management

- **CI** fails on:
  - any CRITICAL finding in the images (Trivy);
  - any reachable Go vulnerability not accepted with a reason in `docs/audit/accepted-vulnerabilities.txt` (govulncheck).
- **Re-run before every release** and monthly, to pick up newly published CVEs:

  ```bash
  bash tests/phase8/vulncheck.sh
  ```

  Then run Trivy on the images (`docs/audit/SECURITY_AUDIT_PHASE8.md` §2) and review accepted entries whenever a dependency changes.
- **Base images and modules are pinned.** Updating them is a code change: bump the digest or version, run CI, and redeploy (§4).
