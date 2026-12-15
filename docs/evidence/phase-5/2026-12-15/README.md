# Phase 5 evidence — Behavioural detection (2026-12-15)

Criteria: `docs/phase5/acceptance-criteria.md`. Design: ADR-0012.

| File | What it shows |
|---|---|
| `k6.txt` | `tests/phase5/k6/behaviour.js` run from `DAVIEL-waf-loadgen` (grafana/k6 2.4.0) against the WAF's public address with the lab policy (`deploy/lab/sites.json`). **11/11 thresholds met, exit 0:**<br>• 21 requests at 1/s on a 20 per 10 s limit, 0 refused;<br>• a burst of 60: 20 served, 40 refused (429);<br>• Juice Shop login with a wrong password: 5 × 401 from the application, then 4 × 429;<br>• sqlmap User-Agent and fake Googlebot 5/5 refused (403), browser 5/5 served;<br>• detection-mode blog served 40/40 above its limit. |
| `e2e.txt` | `tests/phase5/e2e.py` on the WAF host, **28/28 PASS**:<br>• policies saved through the dashboard API, invalid one refused (422);<br>• trusted proxy rendered;<br>• **crawler allowlist:** Googlebot from the published lab range served 40/40 above the limit and never scored, from another address refused;<br>• trusted proxy vs forged `X-Forwarded-For`;<br>• login lock after 5 failures, kept across a new bundle;<br>• credential stuffing (20 failures from 5 addresses → event);<br>• traffic spike after 6 minutes of learning (detection-mode site served all 300);<br>• events and overview categories;<br>• audit chain. |
| `dataplane-unit-tests.txt` | `go test -race` (29 tests): `wafbehavior` (keys, block period, crawler exemption, session hashing, monitor mode, brute force, stuffing, baseline, bot scoring, bounded store), `wafintel` (crawler states), `intel`, `sitecfg` (policy validation and rendering, trusted proxies), `agent`, `wafevents`. |
| `integration-tests.txt` | `tests/phase2/db-test.sh` (PostgreSQL 17): API, authn, ingest and intel packages pass with the behaviour fields in site configurations. |

## Notes

- **First e2e run: 14/28.** The 14 failures were in the test's own shell loops (`$(seq N)` expanded on the host), not in the product: the single-request checks passed. Fixed and rerun in full; the recorded run is the rerun.
- **Spike threshold.** The baseline learned about 20 requests per minute; the threshold was the configured minimum, 60. The event reports "61 requests this minute, threshold 60": it fires on the first request above the threshold.
- **Intermittent `wafevents` failure.** In one full unit run on the lab host, while other builds were running, `TestBlockedEventIsRedacted` failed once without a captured message. It passed in 11 later runs and in the recorded run. Tracked as TD-21.
- **Fixed before the run.** Design review found that a real Googlebot would be refused as "fake" whenever the Google ranges are not loaded (the default). Fixed: such crawlers are "unverified" (`TestCrawlerStates`).
- Lab addresses come from DHCP; nothing in the evidence depends on them except the WAF address passed to k6 at run time.
