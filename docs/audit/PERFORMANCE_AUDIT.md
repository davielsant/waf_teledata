# Performance Audit — JSON inspection cost

Date: 2026-12-14. Status: **open** (risk R17, limitation L-015, ADR-0002 criterion 6).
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

## 5. Proposed performance targets (to be approved by the project owner)

These are **targets**, not measurements. ADR-0002 criterion 6 stays as written until the owner changes it.

| Traffic (PL1, blocking, reference host, uncontended) | p95 overhead target | Notes |
|---|---|---|
| GET with ≤ 20 query args | ≤ 5 ms | Currently +2.6 ms (shared VM): met |
| JSON ≤ 1 KB, ≤ 50 fields | ≤ 10 ms | Currently +17 ms: not met |
| JSON ≤ 16 KB | ≤ 10 ms (ADR) — a realistic interim target is ≤ 50 ms | Currently +216 to +460 ms: not met |
| JSON > 16 KB up to the site limit | Bounded by the per-site argument and body limits | Defined per site |
| Multipart upload ≤ 1 MB | To be measured | No data |
| Malicious requests | Same order as benign (CRS evaluates all rules in anomaly mode) | To be measured |
| Throughput | Report req/s per vCPU per shape; size from it | ~57 req/s per vCPU for 0.5 KB JSON (shared VM) |
| Memory | No unbounded growth; peak per worker documented | Soak passed; peak under load 1.1–1.8 GiB with large bodies |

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
