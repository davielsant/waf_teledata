# ADR-0012 — Behavioural detection in the data plane

**Status:** Accepted · 2026-12-15 (Phase 5)

## Context

Phase 5 (roadmap doc 11) adds:
- rate limits;
- baselines;
- brute-force and credential-stuffing detection;
- bot scoring;
- verified crawlers.

These decisions must run on every request without calls to other services (ADR-0001) and before Coraza (doc 02: cheap rejections first). Request bodies must not be stored (CLAUDE.md rule 10).

## Decision

1. **Two Caddy handlers in a new module `wafbehavior`.** The order is `waf_intel → waf_ratelimit → waf_bot → inspect_limit → coraza_waf → reverse_proxy`.
   - Both read the site's policy from `behavior/<site>.json`, a file inside the signed bundle generated from the site configuration. Policy changes therefore go through validation, signing, probes and rollback like every other change.
   - All state is in process memory: sharded token buckets bounded to 200,000 keys per rule. When a rule is full it forgets idle keys first, then serves untracked keys rather than growing without bound.
   - State is shared across configuration reloads, so publishing a bundle does not reset counters or running locks of unchanged rules.
2. **Rate limits** are token buckets of `requests` per `window_seconds`.
   - **Key:** client address, a session cookie (hashed; its value is never stored or logged), or the whole site.
   - **Scope:** a path prefix and methods.
   - **When exceeded:** 429 with `Retry-After`, optionally keeping the key blocked for `block_seconds`.
   - Verified crawlers are exempt from per-address limits, but never from site-wide ones.
3. **Login protection** watches the response status of a login endpoint (default 401). The body is not read, so usernames and passwords never reach the WAF's state or events.
   - After `max_failures` within `window_seconds`, the address is locked (429) for `block_seconds`, without reaching the application.
   - Failed logins across all addresses are counted per minute. Reaching `stuffing_failures_per_minute` raises a credential-stuffing event (detection; per-address locks still apply).
4. **Traffic baseline:** an exponential average of requests per minute per site.
   - A minute above `factor ×` the baseline (and at least `min_per_minute`) raises a traffic-spike event after 5 minutes of learning.
   - Spike minutes are capped at the threshold before they update the average, so an attack does not raise its own baseline.
   - Detection only; enabled by default with factor 5 and a minimum of 600 per minute.
5. **Bot score, 0–100,** from local signals only:

   | Signal | Score |
   |---|---|
   | Fake crawler: the User-Agent claims Googlebot/Bingbot from outside its published ranges | 100 |
   | Scanner User-Agent (sqlmap, nikto, …) | 90 |
   | No User-Agent | 50 |
   | Automation library | 30 |
   | Missing `Accept` | +10 |
   | Browser User-Agent without `Accept-Language` | +15 |
   | Velocity above `velocity_per_10s` | +25 |
   | Half of the reputation score from `waf_intel` | + score ÷ 2 |

   - Mode `log` (the default) records scores ≥ 50; mode `block` also refuses scores ≥ 90 with 403.
   - The score is stored in the `waf_bot_score` variable for the Phase 7 challenges.
6. **Verified crawlers by published address ranges, not reverse DNS.** Reverse DNS would put a network call on the request path. `waf_intel` checks the claimed crawler against allow sources named after it (`googlebot*`, `bingbot*`; Phase 4 sources) and passes the result to the next handlers:
   - `verified` when the address is inside the crawler's ranges;
   - `fake` only when those ranges are loaded and the address is outside them;
   - `unverified` when no ranges are loaded. A real crawler must never be refused because its ranges are missing.
7. **Client address.** Node-wide `trusted_proxies` (env `TRUSTED_PROXIES`) are rendered into Caddy's server options, so `X-Forwarded-For` is believed only from those ranges. Prefixes wider than /8 (IPv4) or /16 (IPv6) are refused.
8. **Detection-mode sites never refuse;** every behavioural rule logs instead. Each rule can also be set to `action: log`.
9. **Events** are redacted security events (engine `waf_behavior`, rules 101000–101041). Categories:
   - `rate-limit`, `brute-force`, `credential-stuffing`, `traffic-spike`, `bot`.
   - At most one event per key, rule and minute; refusals beyond the first are not recorded one by one.

## Consequences

- Limits are per node. With several WAF nodes, each enforces its own share (Stage 2 can use Valkey; doc 02).
- A proxy restart clears counters and locks: brute-force locks are short-lived by design, not a ban list. Long-term bans belong to threat intel (manual entries) or the Phase 7 response engine.
- Crawler verification depends on the crawler range sources. The built-in Google/Bing sources stay disabled until their terms are reviewed (L-034). Until then, claimed crawlers are `unverified`: neither exempt from per-address limits nor scored as fake.
- Credential stuffing is detected, not prevented, beyond per-address locks. Distributed low-and-slow stuffing needs challenges (Phase 7).
