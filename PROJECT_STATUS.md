# PROJECT_STATUS — resume point

Last updated: 2026-12-15. **Phases 0–4 complete** (tags `phase-0-complete` … `phase-4-complete`; CI green). **Current phase: Phase 5 — Behavioural detection (not started).**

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
| Reputation uses the connection address; trusted proxies and score use pending | L-033 | 5 |
| Crawler allow ranges disabled until their terms are reviewed; Tor list without published terms | L-034 | Terms review |
| Management over HTTP + SSH tunnel; TOTP only; per-instance login limiter; node-wide publication | L-027–L-030 | 8/9 |
| 0.5 KB JSON p95 overhead +11 to +13 ms vs ≤ 10 ms; 904-field JSON far above | PERFORMANCE_AUDIT, R17 | 8 |
| Event retention job; request totals | TD-20, L-023 | 8 |
| ACME only tested with Pebble; external origin firewall untested | L-021, L-022 | First production site |
| Licence of own code | LICENSE_AUDIT | Before distribution |

## Lab state

The Phase 4 stack runs on `DAVIEL-waf-bench` from `~/p4/deploy` (project `wafteledata`, lab overlay). It was upgraded in place from `~/p3/deploy`, and `~/p4/deploy/secrets` is now the authoritative copy (it adds `pg_intel_password`).
- Lab feeds are served from `lab/feeds/` by `lab-feeds`. The real Spamhaus DROP and Tor feeds are fetched through `intel_egress`.
- The dashboard listens on host `127.0.0.1:8443` only (SSH tunnel). Ports 80/443/8080 accept only the load generator through non-persistent `DOCKER-USER` rules.
- Addresses come from DHCP: check them before use.

## Next concrete task (Phase 5 — Behavioural detection)

Roadmap: `waf_ratelimit`, `waf_bot`, brute-force detection, reputation scores combined with behaviour; evidence per doc 11. Start with per-site rate limits in the data plane (local state only, ADR-0001), including `trusted_proxies` (L-033).
