# PROJECT_STATUS — resume point

Last updated: 2026-12-23. **Phases 0–9 complete** (tags `phase-0-complete` … `phase-9-complete`; CI green). The roadmap's phases are done; next work is Stage 2 (see Residual items).

## Phase 10 — category A limitations (complete 2026-12-23)

Owner request of 2026-12-16: implement, test and document the category A limitations in seven stages. Report per stage in `docs/phase10/`.

**Stage 1, performance and overload: done 2026-12-17** (`docs/phase10/stage-1.md`, ADR-0016).
- **Inspection cost:** Coraza 3.8.2, a sound literal prefilter in the RE2 operator, and GC tuning. 904-field JSON p95 324 → 116 ms; 4-CPU throughput ×3.3. Detection identical: go-ftw 4,987/4,987, prefilter soundness over 143,117 inputs.
- **Split JSON injections** (SQLi and XSS across adjacent fields): rules 100110 and 100111; per-site `json_cross_field`, log by default.
- **Limits:** JSON depth limit of 64; the limits cannot be bypassed (tested).
- **Admission:** site, organization (platform share) and node bounds; load metering in Usage, Overview and Platform, with an alert at 80 %.
- **Defects fixed on the way:**
  - cross-tenant attribution of events from new sites (ingestor cache);
  - sites with bodies under 128 KiB generated a configuration Coraza refused;
  - log-only detections were never audited.
- **Statuses:** L-006, L-015, L-017 and L-050 PARCIALMENTE RESUELTA; L-018 MITIGADA.
- **Tests:** DB 48; lab e2e 22/22; Phase 9 regression 46/46; Phase 7 regression 51/51.

CI of the stage 1 commit: green (run 50086457505).

**Stage 2, inspection coverage: done 2026-12-17** (`docs/phase10/stage-2.md`, ADR-0017).
- **WebSocket messages** inspected with the site's CRS through `waf_websocket`: frame parsing, limits, 1008 on attacks.
- **Per-site response inspection:** CRS 950–956; gzip decoded; bounded.
- **OpenAPI:** headers, cookies, form, multipart, formats, uniqueItems, multipleOf, not and true oneOf; YAML import in the dashboard.
- **Statuses:** L-014 RESUELTA; L-004 and L-043 PARCIALMENTE RESUELTA.
- **Tests:** lab e2e 34/34; stage 1 e2e 22/22; Phase 9 46/46; Phase 7 51/51; go-ftw 4,987/4,987; DB 49.

CI of the stage 2 commit: green (run 50095963709).

**Stage 3, events and observability: done 2026-12-17** (`docs/phase10/stage-3.md`).
- **Event status:** every event has its effective status and source (waf, proxy or origin) through `waf_events_tx`; X-Request-Id equals the event ID.
- **Event pipeline:** drops counted per site, with queue and spool fill metered each minute; alerts at 80 % and on drops; configurable spool bound and disk guard.
- **Statuses:** L-023 RESUELTA; L-024 MITIGADA.
- **Tests:** lab e2e stage 3; stage 2 e2e 34/34; stage 1 e2e 22/22; Phase 9 46/46; Phase 7 51/51; go-ftw 4,987/4,987; DB 50.

CI of stage 3: green after a dependency fix (run 50308271213).

**Proxy memory soak: done 2026-12-21** (`docs/phase10/stage-3.md`, `docs/evidence/phase-10/soak/2026-12-21/`).
- **No leak:** live heap flat over 4 h of mixed traffic and over 11 reloads under load; the 1.52 GiB of stage 3 was `GOGC=400` headroom plus reload overlap.
- **Fix:** @rx prefilters shared across rules and sites (they were the largest live item, 48–56 MB); the WebSocket handler releases its WAF on reload. Live heap 136 → 76 MB, container under load 850–960 → 529–599 MiB.
- **New limitation:** L-053, every publication rebuilds every site's WAF.

CI of the soak commit: green (run 50920002110).

**Stage 4, shared behaviour state, login protection, challenges: done 2026-12-22** (`docs/phase10/stage-4.md`, ADR-0018).
- **Shared state:** rate limits, login and account locks and credential-stuffing mode shared between nodes through `waf-agent` and the API (in memory, every 2 s), and restored after a proxy restart. No per-request call (ADR-0001), no new service (Valkey not adopted).
- **Login protection:** failure by redirect or response text, per-account locks, distributed stuffing answered with browser checks on every node.
- **Challenges:** shared HMAC key (`secrets/challenge_key`) with rotation.
- **Statuses:** L-035, L-036 and L-044 PARCIALMENTE RESUELTA.
- **Tests:** lab e2e stage 4 36/36 (two nodes); every Go module with `-race`.

CI of stage 4: green (run 51140040093).

**Stage 5, continuous learning: done 2026-12-22** (`docs/phase10/stage-5.md`, ADR-0019).
- **Shadow stage:** approved rules are observed on real traffic (patches log, exclusions stay off) until a person promotes them; figures per rule in the dashboard.
- **Virtual patches before CRS:** they refuse first and their events are their own.
- **Exclusion watch:** attack-like traffic at an excluded argument from 3 sources retires the exclusion automatically (fail-safe).
- **Thresholds:** per organization and per site; multi-rule false positives become exclusions after an operator report.
- **Statuses:** L-038 and L-040 PARCIALMENTE RESUELTA; L-041 MITIGADA; L-042 RESUELTA.
- **Tests:** lab e2e stage 5 38/38; Phase 6 regression 39/39; DB 55 (migration 000010); every Go module with `-race`.

CI of stage 5: green (run 51162720605).

**Stage 6, platform security: done 2026-12-22** (`docs/phase10/stage-6.md`, ADR-0020).
- **Second factors:** security keys and passkeys (WebAuthn) next to TOTP; administrators reset another user's password and/or second factors.
- **Login throttle** in PostgreSQL, shared by every API instance.
- **Response headers:** per-site security header policy, on origin responses and the WAF's own refusals.
- **Database:** PostgreSQL accepts TLS 1.3 only on the network (verify-full); the superuser is refused there.
- **Management host without traffic** (`control-only.yaml`): nodes upload their events; the signing key on a host that serves nothing.
- **Statuses:** L-025, L-029 and L-048 RESUELTA; L-020 and L-028 PARCIALMENTE RESUELTA; L-051 events half done.
- **Tests:** lab e2e stage 6 38/38; stage 5 regression 38/38; DB 58 (migration 000011); every Go module with `-race`.
- **CI of stage 6:** green (run 51184579625).

**Stage 7, availability: done 2026-12-23** (`docs/phase10/stage-7.md`, ADR-0021).
- **Proxy start:** the proxy starts on the last verified bundle (`waf-start`), the agent runs its probes once per start; a tampered release is never started.
- **Shared address:** keepalived (`deploy/ha.yaml`) moves one service address to a node whose proxy runs a signed bundle. Lab: node failure 0.6–1.7 s, node on the bootstrap 1.0–1.4 s, planned maintenance 0 s; no attack passed.
- **Negative result:** a single node's restart is not faster (9–22 s; Docker's stop and start dominate).
- **Node pools:** an organization can be placed on dedicated nodes; one signed bundle per pool.
- **Defects fixed:** keepalived silently disabled its readiness check without SETUID/SETGID; the agent forgot its bundle when it caught a stopping proxy (race present before this stage).
- **Statuses:** L-050 RESUELTA; L-047 PARCIALMENTE RESUELTA.
- **Tests:** lab e2e stage 7 55/55 (run 3); stage 6 regression 38/38; DB 59 (migration 000012); every Go module with `-race`.
- **CI of stage 7:** red on shellcheck (run 51366358963), green after the fix (run 51368797140).

**Phase 10 complete: final report in `docs/phase10/final-report.md`** (16 points; pending work in its §15).

## Phase 9 outcome (commercial readiness)

- ADR-0015. Migration 000007.
- **Provider and platform role.** The installation's organization is the provider; `platform` exists only there (database trigger). It manages organizations, nodes and global feed sources and sees counts and usage totals, never tenant content.
- **Organizations and delegated administration.** Create, first administrator (temporary password, MFA at first sign-in), suspend/reactivate with a reason (sessions end, sites leave the nodes at the next publication).
- **Publication per organization** (`sites.published_config`): a publication ships the caller's drafts and rules only; others go out as they last published (L-030 fixed).
- **Intel per organization** (`threat_indicators.org_id`, forced RLS; snapshot format 2 with `org`; `waf_intel` option `org`): manual entries and automatic blocks apply to the organization's sites only (L-032 fixed, L-045 mitigated). Two cross-tenant leaks of intel entries found and fixed.
- **Multi-node:** `waf-agent` pull mode (`CONTROL_URL`, node token, signed archives verified as before), `deploy/node/compose.yaml`, Platform → Nodes shows applied versions.
- **Usage metering:** per site and minute from the proxy, stored idempotently, Dashboard → Usage and Platform totals (L-023 partly fixed).
- **Evidence:** cross-tenant negative suite (`TestCrossTenantNegativeSuite`) and full integration run, 45 tests; lab e2e 46/46 with two nodes; Phase 7 regression on the new images.
- Acceptance: `docs/phase9/acceptance-criteria.md`. Evidence: `docs/evidence/phase-9/2026-12-16/`.

## Phase 8 outcome (production hardening)

- **Security audit.** `docs/audit/SECURITY_AUDIT_PHASE8.md`; no open critical.
  - **Trivy:** 0 CRITICAL on the 5 images. The only HIGH, `go-jose` v3, has no fix, is not reachable and is accepted.
  - **govulncheck:** clean except the accepted entries.
  - **`npm audit`:** 0.
  - **ZAP:** dashboard 0 High/Medium/Low; WAF front 0 High/Medium.
  - **Exposure:** only 22/80/443.
- **Fixes.** Runtime images moved to Debian 13 distroless (with `libre2-11` and its Abseil libraries); `x/net`, `x/crypto`, `compress`, OpenTelemetry and `vite` raised; security headers on WAF-generated responses and the dashboard.
- **CI gates:** Trivy (CRITICAL) and govulncheck (`docs/audit/accepted-vulnerabilities.txt`).
- **Restore drill:** RTO 12.4 s and RPO 6.0 s, measured. It found two restore defects, both fixed: `.env` handling, and database restore ordering.
- **Load and failure:** zero unexpected results with the control plane down for 2 min, and every outage event ingested. The proxy restart costs about 5.2 s (single node, L-047).
- **Event retention (TD-20)** and the operations runbook.
- Acceptance: `docs/phase8/acceptance-criteria.md` (10/10). Evidence: `docs/evidence/phase-8/2026-12-15/`.

## Phase 7 outcome (advanced protection)

- ADR-0014.
- **`waf_api`** (in `wafbehavior`, after `waf_bot`) validates requests under a site's `api_security` prefixes against OpenAPI 3.0/3.1 JSON documents (`dataplane/apischema`, standard library only).
  - It checks paths, methods, path and query parameters, and JSON bodies (documented JSON Schema subset).
  - Blocking sites answer 400; events never carry values.
- **`waf_bot` mode `challenge`.**
  - Self-hosted proof-of-work page (nonce CSP), HMAC-signed challenge, clearance cookie bound to the address and User-Agent.
  - The threshold drops during traffic spikes. The WAF's cookie is stripped before the origin.
- **Response engine** (API loop + "Evaluate now"):
  - **Blocks:** attack bursts and repeated brute force block single addresses; escalation goes to /24 (/48) and never wider (also a database CHECK).
  - **Limits:** at most N blocks an hour, the rest pending for a person; every block expires.
  - **Never blocked:** protected ranges, trusted proxies, allowlists and the agent's own probe address.
  - **Defaults:** monitor mode. Blocks are `auto-response` intel indicators in the signed snapshot.
- Acceptance: `docs/phase7/acceptance-criteria.md` (11/11). Evidence: `docs/evidence/phase-7/2026-12-15/`:
  - lab e2e 51/51;
  - integration 43;
  - unit 31.

## Phase 6 outcome (continuous learning)

- ADR-0013 (refines ADR-0007). The learning engine is written in Go (`learning/`, binary `waf-learn`), so replay uses the data plane's own engine: Coraza with RE2, the pinned CRS and the site's directives (`sitecfg.CorazaDirectives`).
- **Pipeline:** extract → cluster → generate → lint → replay → store. It runs every hour or on demand from the dashboard. It proposes:
  - **exclusions** for single-rule false positives from unflagged sources;
  - **virtual patches** for multi-source attack campaigns.
- **Isolation:** role `waf_learning` can only propose (grants plus a trigger). The container has no key and no bundles volume, and is on `ctrl` only. `dataplane/rulelint` is checked by the engine, the API at approval and the bundle builder before signing.
- **Review:** approval needs 1 or 2 people. Versions are kept per rule. Publication ships `rules/sites/<site>/{before,after}-crs.conf`. Manual rollback publishes at once. The monitor retires a deployed virtual patch after N false-positive reports.
- Acceptance: `docs/phase6/acceptance-criteria.md` (13/13). Evidence: `docs/evidence/phase-6/2026-12-15/`:
  - lab e2e 39/39 with the real CRS;
  - integration 38;
  - unit 23.

## Phase 5 outcome (behavioural detection)

- ADR-0012. New module `dataplane/caddy/wafbehavior` with two handlers:
  - `waf_ratelimit`: token buckets by address, session (hashed) or site; login brute-force lock by response status; credential-stuffing and traffic-spike events.
  - `waf_bot`: score from User-Agent, headers, velocity, fake crawler and reputation; logs by default, blocks ≥ 90 in block mode.
- State is in memory, shared across reloads and bounded. Nothing on the request path calls other services.
- Per-site policy in the site configuration (`dataplane/behavior`), shipped in the signed bundle as `behavior/<site>.json`; JSON editor on the Sites page.
- Crawlers are verified by published ranges via `waf_intel`, with three states: verified, fake (only when the ranges are loaded) and unverified.
- Node-wide `TRUSTED_PROXIES` for CDNs and load balancers.
- Acceptance: `docs/phase5/acceptance-criteria.md` (12/12). Evidence: `docs/evidence/phase-5/2026-12-15/` (k6 11/11 thresholds, lab e2e 28/28, unit 29/29).

## Phase 4 outcome (threat intelligence)

- ADR-0011. `intel-worker` (role `waf_intel`, the only service with Internet egress) refreshes the feeds:
  - Spamhaus DROP v4/v6, at most daily;
  - the Tor exit list, as a score signal only;
  - administrator-added feeds, https and public addresses only.
- The API builds the snapshot under these rules:
  - one source ≥ 0.90 blocks alone; otherwise two sources are needed;
  - allow entries and protected ranges always win;
  - each entry carries its own expiry.
  - It signs the snapshot as an intel bundle only when it changed.
- `waf-agent` applies intel bundles on their own channel. The `waf_intel` Caddy handler reloads the local file, enforces expiry itself and emits redacted events (category `reputation-ip`).
- Dashboard "Threat intelligence":
  - status, address lookup and source toggles;
  - manual block/allow with a reason, limits and audit;
  - Spamhaus attribution.
- `deploy/scripts/upgrade-roles.sh` creates roles added after the first install; the lab was upgraded from Phase 3 in place.
- Acceptance: `docs/phase4/acceptance-criteria.md` (12/12). Evidence: `docs/evidence/phase-4/2026-12-15/`.

## Residual items

| Item | Tracked | Phase |
|---|---|---|
| Shared node resources between organizations; additional nodes need shared certificates (events are uploaded since stage 6); node tokens without expiry | L-050, L-051 | Phase 10 stage 1 / 6 (partly), stage 7 |
| Behaviour state shared approximately and only while the API is reachable; slow credential stuffing below the threshold; crawlers unverified without range sources | L-035–L-037 | Phase 10 stage 4 (partly) / 7 |
| API schema subset, challenges need a browser, no LLM | L-043, L-044, L-046 | — |
| Learning: shadow measures only requests that produce events; replay from redacted events; multi-rule false positives need a report; an attack seen only by an excluded rule stays unseen | L-038–L-041 | Phase 10 stage 5 (partly) |
| Crawler allow ranges disabled until their terms are reviewed; Tor list without published terms | L-034 | Terms review |
| Management over HTTP + SSH tunnel (L-027); no self-service password reset (L-028); login throttle shared since stage 6 (L-029) | L-027–L-029 | Phase 10 stage 6 (partly) |
| 0.5 KB JSON p95 overhead +11 to +13 ms vs ≤ 10 ms; 904-field JSON far above | PERFORMANCE_AUDIT, R17 | 8 |
| No load balancer in front of the nodes (proxy restart ~5 s outage on one node); go-jose v3 accepted; origin response headers configurable since stage 6 | L-047–L-049 | Stage 7 / Phase 10 stage 6 |
| ACME only tested with Pebble; external origin firewall untested | L-021, L-022 | First production site |
| Licence of own code | LICENSE_AUDIT | Before distribution |

## Lab state

The Phase 10 stack (images `phase10`) runs on `DAVIEL-waf-bench` from `~/p10/deploy`; the Phase 9 one was at `~/p9/deploy` (project `wafteledata`, lab overlay; run lab tests with `COMPOSE_PROJECT_NAME=wafteledata`). `~/p10/deploy/secrets` is the authoritative copy (pre-upgrade backups in `~/p10/deploy/backups` and `~/p9/deploy/backups`). A second data-plane node runs as project `wafnode2` (`~/p10/deploy/node`, `lab/node2.lab.yaml`, loopback 127.0.0.2, pull mode). Drill backups (they contain the signing key) are in `~/drill-safety` (mode 0700). The lab-only Pebble files (`lab/pebble-minica.pem`, `lab/pebble-config.json`) are not in the repository: copy them on each upgrade. The k6 scenarios run from `DAVIEL-waf-loadgen` (`~/p5k6`).
- Lab feeds are served from `lab/feeds/` by `lab-feeds`. The real Spamhaus DROP and Tor feeds are fetched through `intel_egress`.
- The dashboard listens on host `127.0.0.1:8443` only (SSH tunnel). Ports 80/443/8080 accept only the load generator through non-persistent `DOCKER-USER` rules.
- Addresses come from DHCP: check them before use. On 2026-12-16/17 the bench VM was frozen in the hypervisor for ~16 h, and its clock was behind when it resumed. After any outage, compare `date -u` with the workstation and run `sudo chronyc makestep` if needed. Lab jobs run detached (`setsid nohup`) with a done-file.

## Next concrete task

The roadmap's nine phases are complete. Before a first production customer: decide the licence of the project's own code, verify ACME against a real CA (L-021), and choose the Stage 2 items (load balancer and node certificate/event sync, L-051; per-organization quotas, L-050) with the project owner.
