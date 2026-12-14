# ADR-0008 — RE2 regex engine and explicit inspection resource controls

**Status:** Accepted · 2026-12-14. The project owner approved the per-shape targets that replace ADR-0002 criterion 6 on 2026-12-14 (§5).

## 1. Context

Phase 0 measured that Coraza + CRS PL1 inspection of JSON bodies costs far more than the ADR-0002 budget of p95 overhead < 10 ms for requests ≤ 16 KB. Profiling (`docs/audit/PERFORMANCE_AUDIT.md`) located the cost:

- ~65 % of CPU is the `@rx` operator in Go's `regexp`, mostly its NFA simulation on large CRS patterns;
- cost scales with **fields × regex rules** (short values) and with **value length × pattern size** (long values);
- no single rule dominates, so removing rules is neither effective nor acceptable.

Options measured with the same harness, data, Go version and hardware (bench VM, 4 vCPU, shared hypervisor):

| Option | Result | Decision |
|---|---|---|
| A. Keep Go `regexp` | Reference | Rejected: slowest on long values |
| B. Coraza `SecRxPreFilter On` | Loses 7 go-ftw detections | Rejected (security) |
| C. RE2 through WebAssembly (coraza-wasilibs, pure Go) | ×6 on a long field, slower on short fields, 10× allocations | Rejected |
| D. **RE2 native through cgo** (go-re2 `re2_cgo` + Debian libre2) | ×1.5 small and many-field JSON, ×10 long field, same allocations | **Adopted** |
| E. Hybrid engine chosen per input length | Not needed: D is better than or equal to Go on every shape measured, including GET | Not implemented |
| F. Per-argument transformation cache (patched Coraza) | Passes Coraza's tests, no gain (allocations ×2–3.7) | Rejected |
| G. NGINX + ModSecurity v3.0.17 + same CRS 4.25.2 | 3–5× slower than D on every shape | Rejected (ADR-0002 option 3) |

## 2. Decision

1. The data plane stays **Caddy + coraza-caddy + Coraza v3 + CRS v4** (ADR-0002 option 1).
2. Coraza's `@rx` operator is replaced at start-up by the project's own **RE2 operator** (`poc/coraza-caddy/rxengine/re2.go`). It is a port of the coraza-wasilibs operator with the prefilter removed. It uses go-re2 in cgo mode against the system libre2, keeps Coraza's `(?sm)` semantics and Latin-1 matching for byte patterns, and supports up to 10 captures. The engine is selected with `WAF_RX_ENGINE=go|re2`. An unknown value stops the process at start-up instead of falling back silently.
3. The candidate image is built with cgo on `distroless/cc` plus Debian `libre2-9` (`Dockerfile.rx`, `RX_BUILD=cgo`).
4. Inspection-cost DoS is bounded by **explicit, per-site, logged controls**. None of them lets a request through uninspected:
   - `inspect_limit` (own Caddy module): at most N concurrent inspections per site. Above that the response is 503 with `Retry-After`, and a log line is written;
   - `SecRequestBodyLimit` per site (1 MB in the candidate; 413);
   - `SecArgumentsLimit 1000` and `SecRequestBodyJsonDepthLimit 1024` (400, rules 200002/200004/200005);
   - server timeouts: `read_header 10s`, `read_body 30s`.
5. Own rule **100100** rejects JSON bodies declared as `application/x-www-form-urlencoded` (content-type confusion). The corpus showed this is a bypass in **both** Coraza and ModSecurity with CRS alone.

## 3. Evidence

All under `docs/evidence/phase-0/json-engine/2026-12-14/` and `docs/evidence/phase-0/profiling/2026-12-14/`.

- go-ftw, CRS 4.25.2, 4,987 tests: 0 failures for the reference engine and for RE2 (three full runs of the adopted operator). Sporadic single failures (different tests each run: 999999-x false-positive tests, 944300-x) also occur with the original Go engine and always pass in isolation. They come from log timing in the harness, not from the engine.
- Own JSON corpus (`tests/json-corpus`, 40 cases): RE2 and Go give identical verdicts on every case. The candidate passes 40/40.
- DoS test (`tests/dos/inspect-limit.sh`): 400 requests of 904 fields at 60-way concurrency, limit 4. 0 attacks answered 2xx; 305 responses were 503, matching 305 logged refusals.
- Unit tests: `rxengine` (differential RE2 vs Go, Latin-1, end to end), `inspectlimit` (refusal never reaches next, peak ≤ limit), both with `-race`.

## 4. Consequences

- **Positive:** measured overhead falls 35–90 % depending on body shape, with no detection change. 4 vCPU handle ~1.7× more small-JSON requests, and the cost of long values is now proportional and small.
- **Negative:** the binary needs cgo and a C++ runtime (`distroless/cc`, libre2, libstdc++). Builds must pin the Debian libre2 version. RE2 does not support backreferences or lookaround, but CRS v4 patterns are written for RE2-compatible engines; any future own rule that RE2 cannot compile fails at load time (fail closed, visible).
- **Maintenance:** the operator is ~120 lines of our code. If coraza-wasilibs or Coraza upstream offer a native RE2 operator without extra dependencies, switch to it after go-ftw parity.
- **Residual cost:** JSON with hundreds of fields still costs ~0.3 ms per field at PL1 (904 fields ≈ +270 ms p50). That is bounded per site by the argument limit and the concurrency limit, not solved. Per-client rate limiting (Phase 5) remains necessary.

## 5. Deviation from ADR-0002 criterion 6 (approved by the owner, 2026-12-14)

Criterion 6 (p95 overhead < 10 ms at PL1 for requests ≤ 16 KB) is met for GET (+2.4 ms). It is just above for a 0.5 KB JSON (+11.5 ms p95, shared hypervisor). It is not met for 16.5 KB with one long field (+20.6 ms) or 12.6 KB with 904 fields (+313 ms). No engine measured meets it: ModSecurity is +59 / +74 / +1,257 ms. Criterion 6 is replaced by the per-shape targets in `docs/audit/PERFORMANCE_AUDIT.md` §5, plus mandatory per-site limits, with re-measurement on dedicated hardware. Approved by the project owner on 2026-12-14 (`docs/evidence/phase-0/owner-signoff-2026-12-14-performance-targets.md`). Against those targets the 904-field case is still not met; it remains an open residual, not an accepted pass.
