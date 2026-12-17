# Phase 10 — Stage 1: performance and overload protection

CI on the stage 1 commit (687462f): green, run 50086457505.

Program: resolving the category A limitations (owner request of 2026-12-16), in the order the owner set. Stage 1 covers L-006, L-015, L-017 and L-018, and through the organization share also L-050. Design: ADR-0016. Evidence: `docs/evidence/phase-10/stage-1/2026-12-16/`.

**Status labels** (owner's list): RESUELTA, PARCIALMENTE RESUELTA, MITIGADA, NO RESUELTA, EXTERNA, NO APLICABLE.

## Audit of the initial state (2026-12-16)

| Item | Found in the code |
|---|---|
| Regex engine | Own RE2 `@rx` operator (`rxengine`, native libre2 through cgo). No prefilter: Coraza's `SecRxPreFilter` is off because it lost go-ftw detections in Phase 0. |
| Coraza | v3.8.1. v3.8.2 is available, with a reworked transformation cache and argument-order and double-evaluation fixes. |
| JSON limits | `SecArgumentsLimit` per site; JSON depth limit **1,024**, inherited from `coraza.conf-recommended`. In-memory body limit fixed at 128 KiB, so a site with `max_body_bytes` < 128 KiB produced a configuration Coraza refused. That is a defect: the validator accepts down to 1 KiB. |
| Cross-field detection | None. CRS evaluates each JSON field alone. |
| Overload | `inspect_limit`: per-site semaphore, 1 s wait, then 503. No organization or node bound, no metrics, one log line per refused request (a log flood under attack). `waf_api` and the behaviour modules run before `inspect_limit`. |
| Already working (kept) | Per-site body, argument and concurrency limits; fail-closed 503; per-client rate limits (Phase 5); automatic response (Phase 7). |

## Per limitation

### L-006 — Hundreds of JSON fields

| | |
|---|---|
| Previous state | Decided, residual: +307 ms p95 for 904 fields, against an engineering target of 50 ms |
| Technical cause | About 100 regex rules evaluated on every argument and argument name. After RE2: 61 % in Coraza's transformation cache (map lookups), 10 % cgo/RE2, 10 % variable lookup, 10 % GC (profile with `tests/perf/inspect`) |
| Solution | **Coraza 3.8.2.** **Sound literal prefilter** in the RE2 operator: the analysis gives up whenever it is unsure; inputs that are not ASCII or are over 512 bytes always go to RE2. **GOGC 400 + GOMEMLIMIT 1600 MiB** in the proxy |
| Files | `dataplane/caddy/rxengine/{prefilter.go,prefilter_test.go,extract_test.go,re2.go,rxengine.go,testdata/crs-rx-patterns.txt}`; every `go.mod` that uses Coraza; `deploy/compose.yaml`, `deploy/node/compose.yaml`, `deploy/.env.example` |
| Migrations | None |
| Tests | `TestPrefilterSoundness`: 143,117 matching inputs over the 293 CRS patterns, 0 refused. `TestPrefilterSkipsBenignValues`: 88 % of benign evaluations skip RE2. go-ftw on the product image: 4,987/4,987. Benchmark harness: identical rules on 10 attack samples. A/B: 3 rounds × 5 configurations |
| Results | 904 fields: p95 **324 → 116 ms**; 4-CPU throughput **11 → 37 req/s** |
| Residual risk | 50 ms not met. The remaining cost is inside Coraza's rule loop. Prefilter soundness rests on the analysis plus tests: a construct mis-modelled in a future CRS release could hide a match. The soundness test runs on every CRS pattern in CI, and must be re-extracted on a CRS upgrade |
| Final state | **PARCIALMENTE RESUELTA** |

### L-015 — Cost grows with the number of fields

| | |
|---|---|
| Previous state | Mitigated, residual |
| Technical cause | As L-006. Limits had not been tested against nested or duplicated structures |
| Solution | **Performance:** as L-006. **Limits:** JSON depth limit of 64 for every site; in-memory limit follows the body limit (fixes the < 128 KiB defect); a test of every bypass form. **Metrics:** per-site load metering (see L-018) |
| Files | `dataplane/sitecfg/sitecfg.go` (+ tests), `tests/perf/inspect/limits_test.go` |
| Migrations | None |
| Tests | `TestLimitsCannotBeBypassed`: nested 69 → 400; at the limit → 200; 61 duplicate keys → 400; 60 nested objects → 400; 61 repeated query parameters or form fields → 400; body over the limit → 413; `+json` deep → 400. Lab: 70 levels → 400, 60 levels → 200 |
| Results | Cost per transaction about a third of Phase 9 (see L-006). No bypass of any limit |
| Residual risk | The per-field cost remains; sizing must use the measured figures |
| Final state | **PARCIALMENTE RESUELTA** |

### L-017 — Attack split across JSON fields

| | |
|---|---|
| Previous state | Inherent to CRS, documented |
| Technical cause | Each JSON field is an independent argument for CRS |
| Solution | Coraza operator `@crossFieldInjection` on the raw body (`TX:json_request_body`), used by own rules 100110 (block) and 100111 (log, `ctl:auditEngine=On`).<br>**Detection:** windows of 2–3 adjacent scalar values, checked with libinjection (SQLi, XSS). A window is reported only if no part is an injection on its own.<br>**Bounds:** depth 64, values of 512 bytes, 4,096 windows; exceeding the windows is reported.<br>**Privacy:** the JSON paths are logged, never the values.<br>**Policy:** per site, `json_cross_field` (log by default), in the dashboard site editor |
| Files | `dataplane/caddy/rxengine/crossfield.go` (+ tests), `rules/custom/110-cross-field-injection.conf`, `dataplane/sitecfg/sitecfg.go`, `web/src/pages/Sites.tsx`, `web/src/api.ts`, `tests/phase2/ftw-product.sh` |
| Migrations | None |
| Tests | **Unit:** 8 split attacks detected, and each of their parts checked harmless alone; 12 legitimate bodies with similar fragments pass; nested objects never joined; decoys hit the window limit; malformed and deep input handled. **Coraza:** block → 403, log → event, off → nothing; the event names paths only. **go-ftw:** with the rule active in block mode, 4,987/4,987. **Lab:** split → 403; halves alone → 200; log mode → 200 + event |
| Results | Detected end to end; cost about 2.4 ms on a 904-field body |
| Residual risk | Only adjacent values; only SQLi and XSS; only JSON bodies. The block-mode event lists rule 100110 twice (chain parent and child): cosmetic |
| Final state | **PARCIALMENTE RESUELTA** |

### L-018 — 503 under overload

| | |
|---|---|
| Previous state | By design (fail closed) |
| Technical cause | One per-site semaphore. Nothing protected the node as a whole or one tenant from another, and there was no visibility |
| Solution | **Bounds in `inspect_limit`:** site, organization and node, always taken in the same order; 1 s queue; 503 with `Retry-After`. **Logging:** refusals throttled to one log line per second per site. **Metering:** per site and minute, refusals per bound, wait time, peak concurrency and the site's limit, carried in the usage record. **Dashboard:** Usage columns; Overview alert at 80 % of the limit and on refusals; refusals per organization in Platform |
| Files | `dataplane/caddy/inspectlimit/*`, `dataplane/caddy/wafbehavior/{usage.go,phase7_test.go,go.mod}`, `dataplane/sitecfg/sitecfg.go`, `controlplane/ingest/ingest.go`, `controlplane/api/{handlers.go,platform.go,server.go}`, `web/src/pages/{Usage,Overview,Platform}.tsx` |
| Migrations | `000008_inspection_load` (usage load columns, functions) |
| Tests | **Unit:** concurrency never above the bound; refused requests never reach the next handler; organization bound shared within an organization and isolated across organizations; node bound across organizations; no slot leaked after a refusal; statistics. **DB:** ingest of load figures (idempotent, invalid records dropped), usage API, overview alert, isolation. **Lab:** 256 requests from 64 concurrent clients at a 2-slot site gave 104 × 200 and 152 × 503, every 503 with `Retry-After`; Usage shows 152 refusals, peak 2/2 and a mean wait of 323 ms; the Overview alert is raised; proxy memory 427 → 504 MiB |
| Residual risk | A distributed flood still causes 503 for legitimate clients (fail-closed). Alerts are shown in the dashboard only; nothing is pushed by email or webhook |
| Final state | **MITIGADA** |

### L-050 — Organizations share a node

| | |
|---|---|
| Previous state | Open (Phase 9) |
| Technical cause | No per-organization quota |
| Solution | `organizations.max_inspections`, set by the platform role (Platform → *Share*, audited, with a reason) and rendered into every site of the organization at publication (`org_max_concurrent`) |
| Files | migration 000008, `controlplane/api/platform.go`, `controlplane/api/handlers.go`, `dataplane/sitecfg/sitecfg.go`, `web/src/pages/Platform.tsx` |
| Migrations | `000008_inspection_load` |
| Tests | `TestOrganizationInspectionShareAndLoad`: an organization cannot set its own share (403); invalid values → 400; the share reaches only that organization's sites. Lab: the share is rendered into the Caddyfile and removed again |
| Results | One organization can no longer take every inspection slot of a node |
| Residual risk | CPU, memory and network remain physically shared; large customers need their own node |
| Final state | **PARCIALMENTE RESUELTA** |

## Defects found and fixed during the stage

| Defect | Found by | Fix |
|---|---|---|
| **Cross-tenant:** events of a site created less than a minute after the ingestor last loaded its site list were stored under the provider organization. Pre-existing since Phase 9; the Phase 9 lab test passed by timing | Phase 9 regression rerun on the stage 1 images | On a miss, the ingestor reloads the site list (at most once a second) before the default organization applies. `TestIngestNewSiteAttribution` |
| A site with `max_body_bytes` < 128 KiB produced a configuration Coraza refuses | `TestLimitsCannotBeBypassed` | In-memory limit = min(site limit, 128 KiB) |
| Log-only cross-field detections produced no event: RelevantOnly audits only 4xx/5xx responses | Stage 1 lab e2e | `ctl:auditEngine=On` on rule 100111's match |
| The Phase 9 lab test reused the second node's container with a new token (the agent reads its token at start) | Stage 1 regression | The test recreates the node (`--force-recreate`); the runbook already says to restart the agent after a token change |
| The legitimate sample "Please select a size; drop off at the door" is refused by CRS 942350 at PL1 | Stage 1 lab e2e | Not a stage 1 regression: a CRS false positive (class of L-009). The test sample was changed |

## Lab

DAVIEL-waf-bench (172.30.36.110, DHCP) was unreachable for some hours. It first looked like inbound ARP was no longer answered. The real cause, found in stage 2, was that the VM had been frozen in the hypervisor for about 16.4 hours (kernel: clock read after 58,924 s), and its clock was 16 hours behind when it resumed. The clock was corrected with `chronyc makestep`. The VM was not restarted; lab jobs now run detached from SSH sessions.
