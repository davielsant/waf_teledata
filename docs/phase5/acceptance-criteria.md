# Phase 5 — Behavioural detection: acceptance criteria

Roadmap scope (doc 11): rate limits, baselines, brute-force/stuffing detection, bot scoring, verified crawlers. Required evidence: k6 scenarios with expected triggers, crawler allowlist test.

Evidence: `docs/evidence/phase-5/2026-12-15/`. Design: ADR-0012.

| ID | Criterion | Evidence | Status |
|----|-----------|----------|--------|
| P5-01 | **k6 scenarios with expected triggers**, run from the load generator against the WAF:<br>• legitimate pace never refused;<br>• burst refused after the limit (429);<br>• 5 failed logins reach the application, then locked;<br>• scanner and fake Googlebot refused, browser served;<br>• detection-mode site never refuses | `k6.txt` (`tests/phase5/k6/behaviour.js`, thresholds = expectations) | ☑ |
| P5-02 | **Crawler allowlist:**<br>• a Googlebot User-Agent from the published range is exempt from per-address limits and never scored;<br>• from elsewhere it is refused;<br>• without loaded ranges it is only "unverified", never refused | `e2e.txt` (crawler section); `wafintel` `TestCrawlerStates`; `intel` `TestCrawlerVerification` | ☑ |
| P5-03 | **Rate limits:**<br>• keys by address, session (hashed) and site, scoped by path and method;<br>• `Retry-After`;<br>• block period;<br>• state kept across configuration reloads;<br>• bounded memory | `wafbehavior` `TestRateLimitKeysBlockAndCrawlers`, `TestStoreIsBounded`; k6 burst; e2e | ☑ |
| P5-04 | **Brute force:**<br>• lock after N failed logins (response status; the body is never read), without reaching the application;<br>• other addresses unaffected;<br>• lock survives a new bundle | `TestLoginBruteForceAndStuffing`; e2e; k6 login | ☑ |
| P5-05 | **Credential stuffing:** many addresses below the per-address limit raise an event | `TestLoginBruteForceAndStuffing`; e2e (20 failures from 5 addresses) | ☑ |
| P5-06 | **Traffic baseline:**<br>• learned per site;<br>• a spike is reported after the learning period, never refused;<br>• spikes do not raise the baseline | `TestBaselineSpike`; e2e (6 minutes of learning, then a spike) | ☑ |
| P5-07 | **Bot scoring** from local signals plus reputation:<br>• block only in block mode on blocking sites;<br>• log by default | `TestBotScoring`; k6 bots; e2e | ☑ |
| P5-08 | **Trusted proxies:** `X-Forwarded-For` is believed only from configured ranges; too-wide ranges are refused (L-033) | `sitecfg` `TestBehaviorPolicyAndTrustedProxies`; e2e (proxy, forged header) | ☑ |
| P5-09 | **Policy:**<br>• validated (no Caddyfile injection);<br>• shipped in the signed bundle;<br>• editable in the dashboard;<br>• invalid policies refused | `TestBehaviorPolicyAndTrustedProxies`; e2e through the dashboard API (policies saved, 422 on invalid); Sites page JSON editor (built and type-checked in CI; not walked through in a browser this phase) | ☑ |
| P5-10 | **Events:**<br>• redacted;<br>• categories rate-limit / brute-force / credential-stuffing / bot / traffic-spike;<br>• one per key and minute | Unit tests; e2e (events, overview) | ☑ |
| P5-11 | **No synchronous calls on the request path** (ADR-0001): no DNS, no control plane | Code review (`wafbehavior`), ADR-0012 | ☑ |
| P5-12 | CI covers the new module | CI run 49569761759 green (13/13 jobs, incl. `go (dataplane/caddy/wafbehavior)`, `web` and the images) on commit 5f02561 | ☑ |

## Defects and issues found while building and testing Phase 5 (fixed unless stated)

| Defect | Found by | Fix |
|---|---|---|
| A real Googlebot would have been refused as "fake" when no Google ranges are loaded (the default), harming search indexing | Design review while writing ADR-0012 | Crawlers are `fake` only when their ranges are loaded; otherwise `unverified` (no score) |
| Brute-force lock triggered on the (N+1)-th failure | Test review | Dedicated failure counter locking on the N-th failure |
| `wafevents` `TestBlockedEventIsRedacted` failed once in a full unit run on the lab host under load (not reproduced in 11 later runs) | Evidence run | Recorded as TD-21; the recorded unit run passes |
| e2e: `$(seq N)` expanded on the host broke the request loops (14 false failures in the first run) | First e2e run | Loop evaluated inside the client container; full rerun |
