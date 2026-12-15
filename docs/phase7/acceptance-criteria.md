# Phase 7 — Advanced protection: acceptance criteria

Roadmap scope (doc 11): API security (OpenAPI import, schema validation), challenges, advanced response engine, optional local LLM. Required evidence:
- schema-violation tests;
- response-limit tests ("cannot block more than /24 automatically", etc.).

Evidence: `docs/evidence/phase-7/2026-12-15/`. Design: ADR-0014.

| ID | Criterion | Evidence | Status |
|----|-----------|----------|--------|
| P7-01 | **Schema-violation tests:** undeclared path or method, parameter out of range, of the wrong type or outside its enum, repeated, undeclared property (mass assignment), wrong property type, pattern, length, items, `anyOf`, invalid or trailing JSON, missing required body, wrong media type, recursive schemas, bounded depth | `apischema` `TestViolations`, `TestDeepBodyIsBounded`; `wafbehavior` `TestAPISchemaEnforcement`; `e2e.txt` (live shop API) | ☑ |
| P7-02 | **OpenAPI import:**<br>• OpenAPI 3.0/3.1 JSON with local `$ref`;<br>• invalid documents refused when saved (422) and when loaded;<br>• unsupported keywords and parameters reported as warnings | `TestCompileErrorsAndWarnings`; `sitecfg` `TestAPISecurityRendering`; `e2e.txt` | ☑ |
| P7-03 | **API enforcement:**<br>• blocking sites answer 400; detection mode and `log` only record;<br>• the body reaches the origin unchanged and is still inspected by CRS;<br>• events name the location and keyword, never the value | `TestAPISchemaEnforcement`, `TestAPISchemaLogModesAndUnknownPaths`; `e2e.txt` | ☑ |
| P7-04 | **Challenges:**<br>• proof-of-work page with a strict nonce CSP, not cacheable;<br>• HMAC-signed challenge bound to the address, fresh for 5 minutes;<br>• clearance cookie (HttpOnly, Secure, SameSite=Lax) bound to the address and User-Agent, with expiry;<br>• no open redirect;<br>• the WAF's cookie never reaches the origin;<br>• scanners refused, API calls not challenged;<br>• detection-mode sites never challenge | `TestChallengeFlow`; `e2e.txt` (work solved as a browser would) | ☑ |
| P7-05 | **Adaptive challenges:** during a traffic spike the threshold drops to `spike_score` and returns after it | `TestAdaptiveChallengeAndMonitorSites` (not repeated in the lab: it needs the 5-minute baseline warm-up, already shown in Phase 5) | ☑ |
| P7-06 | **Response-limit tests:**<br>• never wider than /24 (IPv4) or /48 (IPv6) — 1,000 attackers over four /24s give /24s only, and a /16 of /24 blocks escalates no further;<br>• the database CHECK refuses /16, /32 IPv6 and blocks longer than 24 h;<br>• the hourly limit makes the rest pending;<br>• protected, trusted-proxy, allowlisted and built-in ranges are never blocked, nor escalated over;<br>• every block expires | `response` `TestNeverWiderThanSlash24`, `TestHourlyCapMakesActionsPending`, `TestProtectedRangesNeverBlocked`, `TestModesExpiryAndRepeats`; `TestResponseEngineLimits` (PostgreSQL); `e2e.txt` | ☑ |
| P7-07 | **Response workflow:**<br>• monitor mode by default (records only);<br>• people approve or reject pending actions and revoke active ones, with a reason;<br>• approval re-checks the hard limits;<br>• revoked prefixes are not blocked again by the next run;<br>• automatic and human actions are audited | `TestResponseEngineLimits`; `TestRBACMatrix`; `e2e.txt` | ☑ |
| P7-08 | **Enforcement through the existing signed intel channel:**<br>• blocks reach the data plane in the next snapshot and expire by themselves;<br>• nothing on the request path calls the control plane (ADR-0001) | `e2e.txt` (forwarded addresses refused by `waf_intel` after the engine ran; revocation served again) | ☑ |
| P7-09 | **Dashboard:**<br>• Automatic response page (mode, limits, actions, approve, reject, revoke);<br>• `api_security` and the challenge settings in the site policy editor | Built and type-checked in CI; every action exercised through the API by `e2e.txt` | ☑ |
| P7-10 | **Local LLM:** optional in the roadmap; not adopted, with the reason recorded | ADR-0014 §4; L-046 | ☑ |
| P7-11 | CI covers the new packages | CI run 49633167176 green (14/14 jobs; `apischema` and `response` in `go (dataplane)` and `go (controlplane)`, `waf_api` and challenges in `go (dataplane/caddy/wafbehavior)`, `db` with `TestResponseEngineLimits`, `web` and every image) on commit c3b846e | ☑ |

## Defects and issues found while building and testing Phase 7 (fixed unless stated)

| Defect | Found by | Fix |
|---|---|---|
| A block revoked by a person would have been enforced again by the next engine run a minute later | Review while writing `TestResponseEngineLimits` | A revoked prefix is not proposed again for a block period (`TestResponseEngineLimits`) |
| The minute loop and "Evaluate now" could evaluate an organization at the same time and record duplicate actions | Review while writing the lab test | Per-organization advisory lock around the evaluation |
| A Phase 5 test used `challenge` as an example of an invalid bot mode | `sitecfg` tests | Example changed |
| **The response engine blocked the WAF's own agent.** After every apply, `waf-agent` probes the proxy with a canary SQL injection (it checks that inspection is on). With several publications in 10 minutes its address crossed the attack threshold and was blocked automatically. | First lab run of `tests/phase7/e2e.py` (6 FAIL of 51) | The agent records the address its probes come from in `state.json` (`probe_source`). The engine treats it as protected (agent test, `TestResponseEngineLimits`). The probes now also identify themselves (`User-Agent: waf-agent-probe`). The lab's response state was reset before the rerun. |
| The lab test split the HTTP head from the body on CRLF, which Python's text mode had already turned into LF (test only) | First lab run | Split on LF |
| Switching from `monitor` to `enforce` did not enforce: actions recorded in monitor mode counted as "recent" and suppressed the blocks for a block period | Second lab run (engine evaluated, 0 blocks) | `monitor` records only suppress repeats while the mode is `monitor` (`TestResponseEngineLimits`: enforce after monitor) |
| After an upgrade the agent's address was unknown until its first probe, so the engine could still record it (second lab run: a monitor action for 10.231.250.2) | Second lab run | The agent learns its address at start with a TCP connection to the proxy |
