# Performance Audit — JSON inspection cost

Date: 2026-12-14. Status: **resolved to the best safe level measured** (ADR-0008), residual cost documented (R17, L-015). Sections 1–6 are the first pass (root cause); §7–§10 are the resolution.
Evidence: `docs/evidence/phase-0/profiling/2026-12-14/`. Harness: `poc/coraza-profile/`.

## 1. Problem statement

With Caddy v2.11.9 + coraza-caddy v2.6.2 (Coraza v3.8.1) + CRS v4.25.2 at PL1, benign JSON POSTs cost far more than the ADR-0002 budget (p95 overhead < 10 ms for requests ≤ 16 KB):

| Measurement | JSON 0.5 KB / 34 fields | JSON 12.6 KB / 904 fields | JSON 16.5 KB / 1 long field | Source |
|---|---|---|---|---|
| Through Caddy, Linux VM, p95 overhead | +17 ms | +460 ms | +216 ms | `poc/coraza-caddy/RESULTS.md` §4.4 |
| Through Caddy, Windows dev machine, median | 15.5 ms | 451 ms | 243 ms | RESULTS.md §4.3 |

## 2. Method

`poc/coraza-profile/main.go` runs Coraza in-process with the **same** directives as the PoC `block.test` site (`coraza.conf-recommended`, `SecRuleEngine On`, PL via `tx.blocking_paranoia_level`, `tx.crs_xml_attr_inspect=1`, CRS v4.25.2 from the verified release) and the **same** bodies as `k6/baseline.js`. One transaction at a time, phases 1–3 plus logging, as the connector does.

Three instruments:
1. Go CPU profile (`-cpuprofile`).
2. Per-rule wall time via a profiling-only patch of Coraza (`ruleprof/patch.sh`, build tag `ruleprof`, `go.ruleprof.mod`). It times `Rule.Evaluate` and `Rule.executeOperator`. The patched copy is never used by the PoC.
3. Engine A/B: the default Go `regexp` against `coraza-wasilibs` v0.3.0 (RE2, aho-corasick and libinjection compiled to WebAssembly, run by wazero, pure Go).

## 3. Findings

### F1. The cost is entirely in Coraza rule evaluation, not in Caddy or the network

In-process p50 (no proxy, dev machine): 13 ms / 361 ms / 185 ms for the three JSON shapes, the same as through Caddy (15.5 / 386 / 195 ms on Linux). Proxy-only latency is < 1 ms.

### F2. ~65 % of CPU is the `@rx` operator in Go's `regexp`, mostly in its NFA simulation

From `pprof-top-pl1-devmachine.txt`:

| Function | Cumulative |
|---|---|
| `corazawaf.(*Rule).doEvaluate` | 93.7 % |
| `operators.(*rx).Evaluate` → `regexp.(*Regexp).find` | 64.9 % |
| `regexp.(*machine).match` (NFA) | 47.7 % |
| `regexp.(*Regexp).backtrack` | 16.0 % |
| `corazawaf.(*Rule).transformArg` (transformation pipeline + cache) | 20.9 % |
| map hashing/lookup (`mapaccess2`, `matchH2`), mostly the transformation cache | ~13 % |

Go's `regexp` guarantees linear time (good: no ReDoS), but its NFA cost per input byte grows with the size of the compiled program. CRS PL1 contains very large alternations (Unix command lists in 932xxx, 934100, the SQL patterns in 942xxx).

### F3. No single rule dominates

Per-rule time (`rule-cost-pl1-*.json`), share of total rule time per request:

| Body | Top rule | Top 5 | Top 14 | Rules evaluated |
|---|---|---|---|---|
| 0.5 KB / 34 fields | 932250 4.6 % | 19.8 % | 40.6 % | 349 |
| 12.6 KB / 904 fields | 932250 4.9 % | 18.8 % | 38.6 % | 349 |
| 16.5 KB / 1 long field | 934100 15.0 % | 34.0 % | 58.7 % | 349 |

The expensive rules are the core detection rules of PL1 (932230/235/250/260/340 RCE, 934100 Node.js injection, 933120 PHP, 942151/190/360/550 SQLi, 941160/170 XSS). Removing or excluding them would remove protection, so **rule removal is not an acceptable fix** (CLAUDE.md rule 9).

Cost grows with **fields × regex rules** (short values: a fixed cost of roughly 3–15 µs per variable per rule) and with **value length × pattern size** (long values).

### F4. RE2 (coraza-wasilibs) fixes long values, not many short fields

Bench VM (Linux, 4 vCPU, shared hypervisor), 3 alternating rounds × 30 transactions, median of round p50 (`ab-goregexp-vs-wasilibs-pl1-benchvm.jsonl`):

| Body (PL1) | Go `regexp` p50 | wasilibs p50 | Speed-up | Allocations per tx (Go → wasilibs) |
|---|---|---|---|---|
| GET | 1.63 ms | 2.30 ms | ×0.71 | 3.2 k → 7.0 k |
| JSON 0.5 KB / 34 fields | 12.2 ms | 14.0 ms | ×0.88 | 6.8 k → 43 k |
| JSON 12.6 KB / 904 fields | 366 ms | 308 ms | ×1.19 | 96 k → 1,015 k |
| JSON 16.5 KB / 1 long field | 180 ms | **30 ms** | **×6.0** | 9.7 k → 43 k |

The WASM boundary adds a fixed cost per evaluation and many allocations. That outweighs RE2's speed on short inputs. **Detection equivalence of wasilibs has not been tested yet** (go-ftw must be run with it before any adoption). Its built-in regex prefilter must be checked too, because Coraza's own `SecRxPreFilter` lost 7 go-ftw detections.

### F5. Memory and GC

Bytes allocated per transaction: 1.3 MB (0.5 KB JSON), 23.6 MB (12.6 KB / 904 fields), 2.1 MB (16.5 KB). This matches the container memory growth seen under load (up to 1.1–1.8 GiB at 10 concurrent clients). GC work (`runtime.scanObject` etc.) is visible but secondary (< 5 % CPU).

## 4. What has NOT been done yet

| Item | Why it matters | Next step |
|---|---|---|
| go-ftw with wasilibs | An engine swap must not lose detections | Run `poc/coraza-caddy/ftw/run.sh` with an image that registers wasilibs |
| Hybrid engine: Go `regexp` for short values, RE2 for long ones | F4 suggests the best of both | Custom operator plugin choosing by input length; must pass go-ftw and the regression corpus |
| NGINX + ModSecurity v3 (PCRE2) with the same harness | Only alternative engine (ADR-0002 option 3) | Lab benchmark with `bench-remote.sh` against an nginx+ModSecurity container with CRS 4.25.2 |
| Transformation cache cost (~13 % map hashing) | Possible upstream optimisation | Profile `transformArg`; report upstream if confirmed |
| Per-site body / argument limits as DoS control | 1,000 fields ≈ 0.4 s CPU per request | Product feature (site policy), not a benchmark trick: requests over the limit are rejected (fail closed) |
| Multipart, malicious traffic, PL2–PL4 profiles | Targets below require them | Extend the harness shapes |
| Dedicated reference hardware | All numbers so far are dev machine or shared hypervisor | `docs/operations/reference-benchmark-host.md` |

## 5. Performance targets — **approved by the project owner on 2026-12-14**

These replace ADR-0002 criterion 6 (the single "p95 overhead < 10 ms for ≤ 16 KB" target). Sign-off: `docs/evidence/phase-0/owner-signoff-2026-12-14-performance-targets.md`. The targets apply to a **dedicated reference host**. The "current" column comes from the shared hypervisor with the adopted engine (§7.3), so it is indicative only.

| Traffic (PL1, blocking, uncontended) | p95 overhead target | Current, RE2 own operator (shared VM) | Status |
|---|---|---|---|
| GET with ≤ 20 query args | ≤ 5 ms | +2.7 ms | Met |
| JSON ≤ 1 KB, ≤ 50 fields | ≤ 10 ms | +11.0 ms (0.5 KB, 34 fields) | **Not met by 1 ms**: confirm on dedicated hardware |
| JSON ≤ 16 KB (interim target) | ≤ 50 ms | +20.7 ms (one 16.5 KB field); **+307 ms (12.6 KB, 904 fields)** | Met for long values; **not met for hundreds of fields** |
| JSON > 16 KB up to the site limit | Bounded by per-site argument, body and concurrency limits | Limits implemented and tested (§8) | Met (control in place) |
| Multipart upload ≤ 1 MB | To be measured | No data | Open |
| Malicious requests | Same order as benign | Not measured with RE2 | Open |
| Throughput | Report req/s per vCPU per shape; size from it | ~89 req/s per vCPU for 0.5 KB JSON; ~3.5 for 904 fields | Reported |
| Memory | No unbounded growth; peak documented | Soak passed with the Go engine; not repeated with RE2 | Open for RE2 |

The 904-field case is the known residual (§10): its cost is the number of (rule × argument) evaluations, not the regex engine. Until it is reduced, sites that receive such bodies must have the argument limit set to what the application needs, and sizing must use the measured per-field cost (~0.3 ms per field per request at PL1).

## 6. Reproduce

```bash
cd poc/coraza-profile
# CRS v4.25.2 and coraza.conf-recommended in ./work (extract from the PoC image: docker create waf-poc-coraza-caddy; docker cp <id>:/etc/caddy/crs ./work/crs)
docker run --rm -v "$PWD:/src" -v "$PWD/work:/work" -w /src golang:1.27.5-bookworm \
  sh -c 'go build -o /work/prof . && cd /work && ./prof -conf /work -crs /work/crs -n 30 -cpuprofile cpu.pprof && ./prof -conf /work -crs /work/crs -n 30 -wasilibs'
# Per-rule cost (profiling-only patched Coraza):
docker run --rm -v "$PWD:/src" -v "$PWD/work:/work" -w /src golang:1.27.5-bookworm \
  sh -c 'bash ruleprof/patch.sh /work/coraza-ruleprof && go build -tags ruleprof -modfile=go.ruleprof.mod -o /work/prof-rules . && cd /work && mkdir -p rp && ./prof-rules -conf /work -crs /work/crs -n 15 -ruleprof /work/rp'
```

## 7. Resolution (second pass, 2026-12-14)

Reference point: tag `phase0-poc-baseline` (commit `5b38667`, Go `regexp` engine). Evidence: `docs/evidence/phase-0/json-engine/2026-12-14/`.

### 7.1 Alternatives measured in-process (bench VM, 1 CPU per container, 3 alternating rounds × 30 tx, p50)

| Body (PL1) | Go `regexp` | RE2 WASM (`rx` only) | RE2 native cgo (`rx` only) | RE2 native, all wasilibs operators | Go + per-argument transformation cache | RE2 native + transformation cache |
|---|---|---|---|---|---|---|
| GET | 1.73 ms | 2.13 | **1.50** | 1.78 | 1.50 | 1.37 |
| JSON 0.5 KB / 34 fields | 14.6 | 13.3 | **9.4** | 9.3 | 15.8 | 8.7 |
| JSON 12.6 KB / 904 fields | 388 | 365 | **251** | 248 | 401 | 249 |
| JSON 16.5 KB / 1 long field | 191 | 30 | **19** | 20 | 174 | 18 |

Files: `ab-engines-pl1.jsonl`, `ab-txcache.jsonl`. The transformation-cache variant is a patched Coraza that passes Coraza's own tests with `-race`. It brings nothing measurable and multiplies allocations by 2–3.7×, so it is **rejected**.

The hybrid engine (Go for short values, RE2 for long ones) was not built. Native RE2 is equal or faster on every shape, including the shortest, so a hybrid would only add a second engine and a selection rule to audit.

After RE2, the profile of the 904-field case is:
- transformation pipeline + cache: 41 %;
- RE2 calls: 34 %, of which the cgo transition is ~23 %;
- variable lookup: 9 %.

The remaining cost is the number of (rule × argument) evaluations: CRS PL1 evaluates ~100 regex rules on every argument. Reducing it further without skipping evaluations would need changes inside Coraza's rule loop. That was not attempted: the gain is uncertain and a fork would have to be maintained.

### 7.2 Detection parity (non-negotiable)

| Check | Go `regexp` (reference) | RE2 (wasilibs cgo) | RE2 (wasilibs WASM) | RE2 own operator (adopted) |
|---|---|---|---|---|
| go-ftw CRS 4.25.2, 4,987 tests | 0 failures in 3 of 4 full runs | 0 in 2 of 3 | 0 in 0 of 3 | **0 in 3 of 3** |
| Single sporadic failures | 944300-149 once | 999999-29 once | 999999-33, 944300-14 | none |
| Same tests in isolation (`FTW_INCLUDE`) | pass | pass | pass | — |
| Own JSON corpus (40 cases) | identical verdicts | identical verdicts | — | 40/40 |

The sporadic failures hit a different test each time, also with the reference engine, and always pass alone. They are `no_match` log checks affected by log timing in the compose harness (TD-15), not engine differences.

### 7.3 Same harness through the full stack (Caddy vs NGINX), PL1

Overhead is measured over each stack's own proxy-only baseline: Caddy `nowaf.test`, and NGINX with `MODSEC_RULE_ENGINE=off`. Load generator VM → WAF VM, k6 2.4.0, 30 s per step.

Same policy for both stacks:
- CRS 4.25.2, PL1, anomaly threshold 5;
- request body on, response body off, audit off;
- JSON depth 1024, 1,000 arguments.

| Request | Coraza + Go `regexp`: p50 / p95 (1 VU) | Coraza + RE2 (wasilibs cgo): p50 / p95 (1 VU) | NGINX + ModSecurity 3.0.17: p50 / p95 (1 VU) | Coraza Go req/s (10 VU) | Coraza RE2 req/s (10 VU) | ModSecurity req/s (10 VU) |
|---|---|---|---|---|---|---|
| GET | +2.2 / +2.4 ms | +2.1 / +2.4 ms | +10.7 / +11.9 ms | 1,516 | 1,591 | 406 |
| JSON 0.5 KB / 34 fields | +15.7 / +18.9 ms | **+9.6 / +11.5 ms** | +47.7 / +59.3 ms | 220 | **367** | 92 |
| JSON 12.6 KB / 904 fields | +404 / +465 ms | **+270 / +313 ms** | +1,157 / +1,257 ms | 9 | **15** | 4 |
| JSON 16.5 KB / 1 long field | +187 / +213 ms | **+18.0 / +20.6 ms** | +64.1 / +73.7 ms | 19 | **198** | 66 |

**Adopted operator** (own `rxengine/re2.go`, image `waf-poc-rx:cgo-own`, `bench/caddy-coraza-re2-own.csv`), same harness, run after the others:

| Request | p50 / p95 overhead (1 VU) | req/s (10 VU) |
|---|---|---|
| GET | +2.3 / +2.7 ms | 1,521 |
| JSON 0.5 KB / 34 fields | +9.3 / +11.0 ms | 356 |
| JSON 12.6 KB / 904 fields | +272 / +307 ms | 14 |
| JSON 16.5 KB / 1 long field | +17.9 / +20.7 ms | 191 |

It is equivalent to the wasilibs cgo build within run-to-run noise.

Files in `bench/`, each with its environment file:
- `caddy-coraza-go.csv`
- `caddy-coraza-re2-wasilibs-cgo.csv`
- `caddy-coraza-re2-own.csv`
- `nginx-modsecurity.csv`

All runs used a shared, overcommitted Proxmox host, so the numbers are **indicative**. They are comparable with each other because the host, VMs and harness were identical.

ModSecurity used the official `owasp/modsecurity-crs:4.25-nginx-202612090212-lts` image (libmodsecurity 3.0.17, PCRE2, CRS 4.25.2; digest in the environment file) with the policy above.
- Its corpus run gives the same CRS verdicts as Coraza, including the same content-type confusion bypass (S-14).
- It was not tuned beyond the image's documented variables. A differently built ModSecurity might perform differently.

## 8. DoS controls (explicit, per site, fail closed)

| Control | Where | Behaviour when exceeded | Test |
|---|---|---|---|
| Concurrent inspections per site (`inspect_limit`, default 16 in `Caddyfile`) | own Caddy module | 503 + `Retry-After` + log; never forwarded | Unit tests (`-race`). `tests/dos/inspect-limit.sh`: 400 heavy requests, 60 parallel, limit 4 → 0 attacks 2xx, 305 × 503 = 305 logged refusals |
| Body size per site (1 MB) | `SecRequestBodyLimit`, Reject | 413 | corpus `limit-body-1.2mb` |
| Arguments (1,000) | `SecArgumentsLimit` + rules 200004/200005 | 400 | corpus `limit-args-1200`, `limit-args-1200-attack-last` |
| JSON depth (1,024) | `SecRequestBodyJsonDepthLimit` | 400 | corpus `limit-depth-1100` |
| Malformed body | rule 200002 (REQBODY_ERROR) | 400 | corpus `malformed-json-attack` |
| Content-type confusion | own rule 100100 | 400 | corpus `ct-form-json-*` |
| Slow headers / bodies | Caddy `read_header 10s`, `read_body 30s` | connection closed | Configuration only (no dedicated slow-loris test yet) |

Worst case per request after these controls, at PL1 with RE2: ~0.3 ms per JSON field, so ~0.3 s for 1,000 fields on one core. `inspect_limit` bounds the CPU one site can take to its slot count. Per-client rate limiting (Phase 5) is still needed so that one client cannot take all of a site's slots.

## 9. Final comparison and selection

| Alternative | Detection | Performance | Security | Maintainability | Licence | Decision |
|---|---|---|---|---|---|---|
| Caddy + Coraza + Go `regexp` (baseline) | reference | slowest Coraza option | OK | upstream as is | C | Superseded |
| `SecRxPreFilter On` | **loses 7 detections** | ~×2 on small JSON | not acceptable | upstream experimental | C | Rejected |
| RE2 WASM (coraza-wasilibs) | parity | worse on short values | OK | upstream plugin, many transitive deps | C + B (embedded notices) | Rejected |
| Per-argument transformation cache | parity (Coraza tests) | no gain | OK | Coraza fork | C | Rejected |
| **RE2 native, own operator + per-site limits + rule 100100** | **parity (go-ftw 3/3, corpus 40/40)** | **×1.5–10 vs baseline** | **DoS bounded, bypass fixed** | ~120 lines of our code, cgo build | **C** (go-re2 MIT, libre2 BSD-3, libstdc++ GCC RLE) | **Selected** (ADR-0008) |
| NGINX + ModSecurity v3 | same CRS verdicts | 3–5× slower than selected | same bypass | C/C++, modules not in Go | C (to be re-read) | Rejected |
| HAProxy + coraza-spoa | same engine as Coraza | same regex cost + SPOE hop | — | Lua/SPOE modules | C | Not measured (no advantage expected) |

## 10. Residual problems

- The approved per-shape targets (§5) are met for GET, long values and the large-body controls. They are **not met** for 0.5 KB JSON (+11.0 ms vs ≤ 10 ms, shared VM) or for JSON with hundreds of fields (+307 ms vs ≤ 50 ms).
- All numbers come from a shared, overcommitted hypervisor. A dedicated reference host is still required for sizing.
- PL2–PL4, multipart and malicious-traffic throughput were not re-measured with RE2.
- Per-client rate limiting does not exist yet (Phase 5).

## 11. Phase 10 stage 1 (2026-12-16, ADR-0016)

Harness: `tests/perf/inspect`, in-process with the product's own directives (`sitecfg.CorazaDirectives`, PL1 blocking, the project's rules) and the product's RE2 operator. `tests/perf/run-ab.sh` runs it on DAVIEL-waf-bench (Xeon W-2135, shared hypervisor), 1 CPU per container, 3 alternating rounds; the throughput run uses 4 CPUs. Evidence: `docs/evidence/phase-10/stage-1/2026-12-16/perf-ab/`.

Median of the three rounds:

| Body (PL1) | Measure | Phase 9 | + prefilter | Coraza 3.8.2 | 3.8.2 + prefilter | + GOGC 400 (adopted) |
|---|---|---|---|---|---|---|
| GET, 3 args | p95 | 2.36 ms | 1.69 | 2.21 | 1.60 | 1.80 |
| JSON 0.5 KB, 34 fields | p50 / p95 | 10.9 / 17.3 ms | 6.1 / 13.3 | 8.6 / 17.2 | 4.8 / 13.1 | **4.9 / 5.6** |
| | req/s, 4 CPUs | 260 | 412 | 367 | 684 | **839** |
| JSON 16.5 KB, 1 long field | p95 | 13.1 ms | 16.6 | 17.5 | 12.0 | **11.6** |
| JSON 12.6 KB, 904 fields | p50 / p95 | 290 / 324 ms | 189 / 220 | 229 / 253 | 126 / 153 | **99 / 116** |
| | req/s, 4 CPUs | 11.2 | 20.0 | 13.3 | 27.1 | **36.5** |
| | MB allocated per tx | 24.7 | 24.8 | 42.8 | 42.9 | 42.9 |

- **Detection parity.** Every configuration triggers the same rule IDs, with the same verdict, on the 10 attack samples of the harness. The adopted build passes go-ftw 4,987/4,987, with 45 ignored as before. `TestPrefilterSoundness` checks 143,117 RE2-matching inputs across the 293 CRS patterns and refuses none of them.
- **Where the time goes now** (904 fields, adopted build):
  - transformation cache: about 33 %;
  - variable materialisation (`GetField`/`FindAll`): about 18 %;
  - operators: about 20 %, of which the prefilter is 9 % and RE2 about 3 %;
  - garbage collection: the rest, reduced by GOGC 400.

  The prefilter lets 88 % of benign evaluations skip RE2. The evaluations that remain are rules whose required literals do occur, or patterns without a usable literal set (28 of 293).
- **Memory.** Coraza 3.8.2 allocates about 43 MB per 904-field transaction (3.8.1: 25 MB). In the lab, 64 concurrent 904-field bodies took the proxy from 427 MiB to 504 MiB (limit 2 GiB; `GOMEMLIMIT` 1600 MiB; node bound 64).
- **Not met.** The 50 ms target for hundreds of fields: 116 ms p95. Reaching it needs work inside Coraza's rule loop, such as evaluating rules grouped by transformation chain or a multi-pattern pass per argument. That means an upstream proposal or a fork to maintain; not attempted in this stage.
