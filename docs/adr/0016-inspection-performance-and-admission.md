# ADR-0016 — Inspection performance, cross-field detection and admission control

**Status:** Accepted · 2026-12-16 (Phase 10, stage 1). Refines ADR-0004 and ADR-0008.

## Context

After Phase 9 the limitations register still listed, for inspection:

- **L-006/L-015:** cost grows with the number of fields. A 904-field JSON body costs about 324 ms at p95 on 1 CPU.
- **L-017:** an injection split across JSON fields passes CRS, which checks every field on its own.
- **L-018:** under overload a site answers 503. There was no isolation between organizations, no node-wide bound and no visibility.

A profile of the 904-field body with the product's own operator (`tests/perf/inspect`) shows where the time goes:

| Share of time | Coraza 3.8.1 with RE2 |
|---|---|
| Transformation cache (map lookups) | 61 % |
| RE2 calls (mostly the cgo transition) | 10 % |
| Variable materialisation | 10 % |
| Garbage collection | about 10 % |

Coraza 3.8.2 changes the transformation cache. Its key is now the value, not the position. It adds a byte budget and fixes argument-order and double-evaluation bugs.

## Decisions

1. **Coraza 3.8.2** in every module. Only Coraza and libinjection-go 0.3.3 → 0.3.7 change. Upstream fixes are preferred to a fork, as before.

2. **Literal prefilter in the RE2 `@rx` operator** (`rxengine/prefilter.go`).
   - **How it works:** for every pattern, a set of literals is derived from the regex syntax tree. At least one of them occurs in any match. If the input contains none of them, the pattern cannot match, and RE2 is not called.
   - **Soundness:** the analysis answers "no constraint" whenever it is unsure. Comparison is ASCII-case-insensitive. Non-ASCII inputs and inputs over 512 bytes always go to RE2.
   - **Coverage:** 265 of the 293 CRS 4.25.2 patterns get a prefilter.
   - **Verification:** `TestPrefilterSoundness` runs 143,117 inputs that RE2 matches, with 0 refused. go-ftw runs on the product image (stage evidence).
   - **Switch:** `WAF_RX_PREFILTER=off` disables the prefilter, for A/B comparison.
   - **Rejected alternative:** Coraza's own `SecRxPreFilter`, which lost go-ftw detections in Phase 0.

3. **Garbage collector tuned in the proxy:** `GOGC=400` and `GOMEMLIMIT=1600MiB`, which is 80 % of the 2 GiB container limit. Both are configurable in `.env`. The memory limit keeps the larger heap target bounded.

4. **Cross-field detection** as a Coraza operator, `@crossFieldInjection`, in our own rules 100110 and 100111. CRS is not replaced.
   - **Input:** the raw JSON body (`TX:json_request_body`) read in document order.
   - **Windows:** 2 or 3 *adjacent* scalar values of one object or array, joined with nothing and with a space. Never a global concatenation.
   - **Detection:** libinjection, for SQLi and XSS. A window is reported only if the join is an injection and none of its parts is one on its own.
   - **Bounds:** depth 64, values up to 512 bytes, 4,096 windows. Exceeding the window bound is itself reported, so decoys cannot hide a payload.
   - **Events:** the rule logs the JSON paths only, never the values.
   - **Per-site policy:** `json_cross_field` is `log` (the default, so an upgrade never starts blocking by itself), `block` or `off`.

5. **Explicit JSON depth limit of 64** (`SecRequestBodyJsonDepthLimit`) for every site; the base configuration allowed 1,024. The in-memory body limit follows the site's body limit. Before this, a site with `max_body_bytes` under 128 KiB produced a configuration Coraza refused.

6. **Admission control in `inspect_limit`, with three bounds** taken in a fixed order (site, organization, node), so there is no deadlock.
   - **Site:** `max_concurrent`, as before.
   - **Organization:** `org_max_concurrent`, set per organization by the platform role (`organizations.max_inspections`) and rendered at publication. This is the per-organization quota of L-050.
   - **Node:** `node_max_concurrent`, 64 by default. It also bounds the memory held by inspections in progress.
   - **Fail-closed:** a request that gets no slot within `wait_timeout` (1 s) is refused with 503 and `Retry-After`. It is never forwarded uninspected.

7. **Load metering.** For each site and minute, the proxy records requests refused at each bound, total wait time, peak concurrency and the site's limit. These figures travel in the existing usage record (migration 000008).
   - **Dashboard:** Usage shows them per day. Overview warns when a site reaches 80 % of its limit, and again when requests are refused.
   - **Platform:** shows refusals per organization.

## Consequences

**Measured on DAVIEL-waf-bench** (Xeon W-2135, 1 CPU per container, PL1 blocking, median of 3 alternating rounds; `docs/evidence/phase-10/stage-1/`):

| Body | p95 before | p95 after | Rate on 4 CPUs, before → after |
|---|---|---|---|
| 904 fields | 324 ms | 116 ms | 11 → 37 req/s |
| 34 fields | 17.3 ms | 5.6 ms | 260 → 839 req/s |

Detection is identical on every attack sample. **The 50 ms target for hundreds of fields is still not met.** What remains is Coraza's per-rule, per-argument work: the transformation cache, variable materialisation, and the 34 % of evaluations the prefilter cannot skip. Going further needs changes inside Coraza's rule loop, such as grouping rules by transformation chain or a multi-pattern pass per argument. That means an upstream proposal or a maintained fork; it is recorded as residual on L-006.

**Memory:** Coraza 3.8.2 allocates more per transaction (about 43 MB instead of 25 MB for 904 fields). The node bound and `GOMEMLIMIT` cap it; the peak under load is in the stage evidence.

**Cross-field detection** covers SQLi and XSS only, which is what libinjection covers, and only adjacent values. Values the application joins from distant fields are not covered.
