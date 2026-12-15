# PROJECT_STATUS — resume point

Last updated: 2026-12-15. **Phases 0–6 complete** (tags `phase-0-complete` … `phase-6-complete`; CI green). **Current phase: Phase 7 — Advanced protection (not started).**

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
| Intermittent `wafevents` unit test failure under load (once) | TD-21 | — |
| Learning: FP evaluation on a corpus (no stored allowed traffic); replay from redacted events; single-rule exclusions only; exclusions not monitored after deploy; patches after CRS | L-038–L-042 | 7/8 |
| Crawler allow ranges disabled until their terms are reviewed; Tor list without published terms | L-034 | Terms review |
| Management over HTTP + SSH tunnel; TOTP only; per-instance login limiter; node-wide publication | L-027–L-030 | 8/9 |
| 0.5 KB JSON p95 overhead +11 to +13 ms vs ≤ 10 ms; 904-field JSON far above | PERFORMANCE_AUDIT, R17 | 8 |
| Event retention job; request totals | TD-20, L-023 | 8 |
| ACME only tested with Pebble; external origin firewall untested | L-021, L-022 | First production site |
| Licence of own code | LICENSE_AUDIT | Before distribution |

## Lab state

The Phase 6 stack runs on `DAVIEL-waf-bench` from `~/p6/deploy` (project `wafteledata`, lab overlay), upgraded in place from `~/p5`, `~/p4` and `~/p3` on the same volumes. `~/p6/deploy/secrets` is the authoritative copy. The lab-only Pebble files (`lab/pebble-minica.pem`, `lab/pebble-config.json`) are not in the repository: copy them on each upgrade. The k6 scenarios run from `DAVIEL-waf-loadgen` (`~/p5k6`).
- Lab feeds are served from `lab/feeds/` by `lab-feeds`. The real Spamhaus DROP and Tor feeds are fetched through `intel_egress`.
- The dashboard listens on host `127.0.0.1:8443` only (SSH tunnel). Ports 80/443/8080 accept only the load generator through non-persistent `DOCKER-USER` rules.
- Addresses come from DHCP: check them before use.

## Next concrete task (Phase 7 — Advanced protection)

Roadmap doc 11: API security, adaptive challenges, dynamic rules, controlled automatic response. Read the Phase 7 row of `docs/phase0/11-roadmap.md` and its required evidence before starting.
