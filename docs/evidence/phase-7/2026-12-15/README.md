# Phase 7 evidence — Advanced protection (2026-12-15)

Criteria: `docs/phase7/acceptance-criteria.md`. Design: ADR-0014.

| File | What it shows |
|---|---|
| `e2e.txt` | `tests/phase7/e2e.py` on `DAVIEL-waf-bench`, against the Phase 7 stack (upgraded in place from Phase 6), with real traffic through the WAF (real CRS 4.25.2, RE2). **51/51 PASS.** See the sections below. |
| `integration-tests.txt` | `tests/phase2/db-test.sh` (PostgreSQL 17, migrations up/down/up including `000005_response`). **43 tests PASS.** `TestResponseEngineLimits` covers:<br>• 4 blocks per hour → the rest pending;<br>• protected range, trusted proxy and the agent's probe address never blocked;<br>• database CHECK refusing /16, /32 IPv6 and blocks over 24 h;<br>• approve, revoke, no re-block after revocation;<br>• monitor mode records only, and switching to enforce enforces;<br>• system audit.<br>`TestRBACMatrix` includes the response routes. |
| `unit-tests.txt` | `go test -race` of `apischema`, `sitecfg`, `agent`, `wafbehavior` and `response`: **31 PASS.**<br>• schema-violation tests: `TestViolations`, 25 cases;<br>• response-limit tests: `TestNeverWiderThanSlash24` (1,000 attackers over four /24s give /24s only), `TestHourlyCapMakesActionsPending`, `TestProtectedRangesNeverBlocked`, `TestModesExpiryAndRepeats`;<br>• challenge flow and adaptive challenges. |

**`e2e.txt` sections:**
- **API schema (shop `/api`).**
  - Valid calls are served.
  - Refused with 400:
    - an out-of-range parameter;
    - a value outside its enum;
    - a mistyped path parameter;
    - mass assignment;
    - a wrong property type;
    - invalid JSON;
    - an undeclared method;
    - an undeclared path.
  - The mass-assignment body passes CRS: only the schema stops it.
  - The 17 `api-schema` events carry no request values.
- **Challenge.**
  - The challenge page is served with a nonce CSP and `no-store`.
  - The proof of work (difficulty 14) is solved as a browser would. The clearance cookie is HttpOnly, Secure and SameSite=Lax.
  - The origin receives `cookies=theme` only, never the WAF's cookie.
  - The clearance is refused from another address; insufficient work is refused; there is no open redirect.
  - Scanners are refused, not challenged.
- **Automatic response** through the trusted proxy (forwarded addresses):
  - 60 attacks from 10 addresses;
  - 9 single-address blocks and one /24 escalation, up to the hourly limit of 10;
  - the second /24 goes to pending, is approved by a person and is then enforced;
  - the protected range and the trusted proxy are never blocked; nothing is wider than /24;
  - blocks are enforced by `waf_intel` through the signed snapshot;
  - revocation serves the /24 again, while the single-address blocks inside it stay;
  - no re-block on the next run; audited.

## Notes

- **Three runs; the recorded one is the third.**
  - **First run (45/51).** The response engine blocked the WAF's own `waf-agent` (10.231.250.2). After every apply its probe sends a canary SQL injection to prove that inspection is on, which counted as an attack. Fixed: the agent records `probe_source` in `state.json`, and the engine treats it as protected. Two failures came from the test's own header parsing (CRLF), also fixed.
  - **Second run (40/51).**
    - The background loop had recorded `monitor` actions from the first run's events, and on switching to `enforce` they suppressed the real blocks.
    - Until its first probe after the upgrade, the new agent had not recorded its address.

    Both fixed: monitor records only suppress repeats in monitor mode, and the agent learns its address at start.
  - **Before the second and third runs,** the lab's leftover response actions were deleted and their indicators expired with the database superuser, so the hourly limit started clean. This was a lab-only reset.
- **Adaptive challenges were not repeated in the lab.** The lower threshold during a traffic spike is covered by `TestAdaptiveChallengeAndMonitorSites`; in the lab it would need the 5-minute baseline warm-up already shown in Phase 5.
- **Dashboard.** The Automatic response page and the policy editor keys build and type-check (CI). They were not walked through in a browser this phase. Every action they call is exercised through the API by `e2e.txt`.
- **Lab state left behind.** At the end of the run the lab's response mode is set back to `monitor`. Lab addresses come from DHCP; the evidence does not depend on them.
