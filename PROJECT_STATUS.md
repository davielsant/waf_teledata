# PROJECT_STATUS — resume point

Last updated: 2026-12-15. **Phases 0–8 complete** (tags `phase-0-complete` … `phase-8-complete`; CI green). **Current phase: Phase 9 — Multi-tenant readiness (not started).**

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
| Intel is node-wide (any organization's operator affects every site on the node) | L-032 | 9 |
| Behaviour state per node and lost on proxy restart; login protection by status only; crawlers unverified without range sources | L-035–L-037 | Stage 2 / 7 |
| API schema subset, challenges need a browser, node-wide automatic blocks, no LLM | L-043–L-046 | 8/9 |
| Learning: FP evaluation on a corpus (no stored allowed traffic); replay from redacted events; single-rule exclusions only; exclusions not monitored after deploy; patches after CRS | L-038–L-042 | 7/8 |
| Crawler allow ranges disabled until their terms are reviewed; Tor list without published terms | L-034 | Terms review |
| Management over HTTP + SSH tunnel; TOTP only; per-instance login limiter; node-wide publication | L-027–L-030 | 8/9 |
| 0.5 KB JSON p95 overhead +11 to +13 ms vs ≤ 10 ms; 904-field JSON far above | PERFORMANCE_AUDIT, R17 | 8 |
| Request totals | L-023 | 9 |
| Single node (proxy restart ~5 s outage); origin response headers; go-jose v3 accepted | L-047–L-049 | Stage 2 |
| ACME only tested with Pebble; external origin firewall untested | L-021, L-022 | First production site |
| Licence of own code | LICENSE_AUDIT | Before distribution |

## Lab state

The Phase 8 stack runs on `DAVIEL-waf-bench` from `~/p8/deploy` (project `wafteledata`, lab overlay), restored from backup in the drill. `~/p8/deploy/secrets` is the authoritative copy. Drill backups (they contain the signing key) are in `~/drill-safety` (mode 0700). The lab-only Pebble files (`lab/pebble-minica.pem`, `lab/pebble-config.json`) are not in the repository: copy them on each upgrade. The k6 scenarios run from `DAVIEL-waf-loadgen` (`~/p5k6`).
- Lab feeds are served from `lab/feeds/` by `lab-feeds`. The real Spamhaus DROP and Tor feeds are fetched through `intel_egress`.
- The dashboard listens on host `127.0.0.1:8443` only (SSH tunnel). Ports 80/443/8080 accept only the load generator through non-persistent `DOCKER-USER` rules.
- Addresses come from DHCP: check them before use.

## Next concrete task (Phase 9 — Multi-tenant readiness)

Read the Phase 9 row of `docs/phase0/11-roadmap.md` and its required evidence before starting (per-organization intel and publication, L-030/L-032).
