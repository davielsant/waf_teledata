# PoC Results — Caddy + coraza-caddy + OWASP CRS

**Runs:** 2026-12-07 (run 1, embedded CRS 4.25.0) and 2026-12-08 (run 2, CRS 4.25.2 LTS from disk, the current configuration). **Raw evidence:** [`docs/evidence/phase-0/poc-coraza-caddy/`](../../docs/evidence/phase-0/poc-coraza-caddy/)

## Environment

| Item | Value |
|------|-------|
| Host | Windows 10 dev workstation, Docker Desktop 29.10.1, WSL2 kernel 6.18.58.1, **4 vCPU / 7.7 GiB** for the Docker VM |
| Go | 1.27.4 |
| Caddy | v2.11.9 |
| coraza-caddy | v2.6.2 |
| Coraza | v3.8.1 |
| CRS | **v4.25.2 LTS**, loaded from the upstream minimal release on disk (sha256 `a2d4b2a5…0d87e`, matches the GitHub asset digest). `load_owasp_crs` (embedded 4.25.0) is **not** used: see the maintenance review. |
| Test client (h1/h2/h3) | `h3client/` (Go, quic-go v0.66.0, MIT) |
| CRS regression | go-ftw 2.5.0 + albedo 0.3.0 backend, harness adapted from coraza-caddy v2.6.2 `ftw/` |
| Load generator | k6 v2.4.0 |

> This is a dev workstation, **not** reference hardware. Latency numbers below are for diagnosis and relative comparison only. They are not capacity figures.

## 1. Functional matrix (run 2): 108 PASS / 3 FAIL

| Check | Result |
|-------|--------|
| The full CRS 4.25.2 loads at PL1, PL2, PL3, PL4 | ✅ |
| Independent per-site modes (`block.test` On, `detect.test` DetectionOnly) | ✅ |
| 8 attacks blocked on the blocking site at every PL: SQLi query/JSON, XSS query/form, LFI, command injection, scanner UA, **command injection in an XML attribute** | ✅ 8/8 × 4 PL |
| The same attacks pass and are logged on the detection site | ✅ (transactions with warnings but no deny are counted per run) |
| Benign GET → 200. Unknown Host → 421. | ✅ all PL |
| **TLS protocol parity at PL1:** all 8 attacks get 403 and the benign request gets 200 over **HTTP/1.1, HTTP/2 and HTTP/3** (negotiated protocol asserted) | ✅ 30/30 |
| Benign search `q=red shoes size 42` | ❌ 403 at PL2–PL4 (rule 932236, plus 920273 at PL4). 200 at PL1. |

## 2. Reload soak: 1,000 forced reloads (both sites, full CRS)

0 failures. Blocking stays effective afterward. Memory (container RSS):

| Reloads | 0 | 100 | 200 | 300 | 400 | 500 | 700 | 900 | 1000 | idle +60 s |
|---------|---|-----|-----|-----|-----|-----|-----|-----|------|------------|
| MiB | 52.5 | 59.8 | 60.5 | 62.5 | 64.4 | 64.4 | 64.8 | 64.9 | 64.9 | 64.8 |

Memory rises for the first ~400 reloads and then plateaus (+0.5 MiB over the last 600). **No unbounded growth.** About 1.1 s per reload on this machine.
Note: this soak ran on the run-2 image before XML attribute inspection was enabled (a one-line config difference).

## 3. CRS regression (go-ftw, CRS 4.25.2 test corpus)

| Configuration | Tests | Failed | Ignored |
|---------------|-------|--------|---------|
| CRS project's test settings (PL4, response body inspection On, `tx.crs_xml_attr_inspect=1`) | 4,987 | **0** | 45 |
| Same + experimental `SecRxPreFilter On` | 4,987 | **7** (932311-7, 942220-2, 942220-4, 999999-14/16/27/30) | 45 |

- 45 ignored: 34 are listed with reasons in `ftw/ftw.yml` (inherited from coraza-caddy upstream: Go `net/http` behavior, upstream CRS issues, Caddy dropping `_` and `.` header names). The other 11 were excluded by go-ftw itself and are not individually identified yet.
- **`SecRxPreFilter` loses detections, so it stays Off.**

### What the first go-ftw runs revealed

1. **XML attribute payloads are not inspected by default in CRS 4.25 LTS.** The fix for GHSA-6jp8-c2w2-x7wr is opt-in (`tx.crs_xml_attr_inspect=1`). Without it, `<a probe="; cat /etc/passwd">` passed (200) while the same payload in element text was blocked. Coraza itself handles `XML://@*` correctly (verified with isolated rules). **Our policy enables it** (id 900510). This needs FP review per site, like any CRS change.
2. 76 response-body tests (950–956) need `SecResponseBodyAccess On`. Production keeps it Off by default (design decision, opt-in per site), so those rules are inactive unless a site enables it.
3. CRS 4.25.2's `crs-setup.conf.example` already defines `SecDefaultAction` for phases 3–5. Coraza rejects duplicates at load, which validation catches.

## 4. Latency (k6, benign traffic, k6 and Caddy share the same 4 vCPU)

### 4.1 Single client (1 VU), PL1, run 2 image

| Request | No WAF median / p95 | WAF (blocking) median / p95 | Added median |
|---------|---------------------|-----------------------------|--------------|
| GET with 3 query params | 1.02 / 7.02 ms | 4.67 / 12.66 ms | **+3.6 ms** |
| POST JSON ~0.5 KB (514 bytes, 34 fields) | 0.87 / 2.12 ms | 25.66 / 51.97 ms | **+24.8 ms** |
| POST JSON, `SecRxPreFilter On` (rejected) | — | 11.83 / 24.08 ms | +11 ms |

### 4.2 Saturation (20 VU, 30 s, 50% GET / 50% JSON POST)

| PL | Site | req/s | median | p95 | p99 | 200 OK |
|----|------|-------|--------|-----|-----|--------|
| 1 | no WAF | 4,496 | 3.0 ms | 11.4 ms | 19.2 ms | 100% |
| 1 | detection | 199 | 88.5 ms | 209 ms | 295 ms | 100% |
| 1 | blocking | 187 | 93.3 ms | 226 ms | 332 ms | 100% |
| 4 | no WAF | 4,715 | 3.0 ms | 10.4 ms | 17.6 ms | 100% |
| 4 | detection | 101 | 180 ms | 422 ms | 552 ms | 100% |
| 4 | blocking | 43 | 324 ms | 1,300 ms | 1,702 ms | **50%** (the benign JSON POST is blocked at PL4) |

### 4.3 Body shape sweep (1 VU, PL1, 10 s per row, 2026-12-08)

Run with `bench-remote.sh` in self-test mode (WAF and k6 on the same dev machine). Raw data: `docs/evidence/phase-0/poc-coraza-caddy/bench-bodies-vus1.csv` (and `-vus5.csv` for 5 VU).

| JSON body | No WAF median / p95 | Detection median / p95 | Blocking median / p95 |
|-----------|---------------------|------------------------|-----------------------|
| 514 bytes, 34 fields | 1.13 / 3.77 ms | 22.0 / 67.6 ms | 15.5 / 33.4 ms |
| 12.6 KB, 904 fields | 1.05 / 2.85 ms | 559 / 1,327 ms | 451 / 661 ms |
| 16.5 KB, 34 fields (one long text value) | 1.12 / 4.48 ms | 232 / 582 ms | 243 / 427 ms |

- Cost grows with **both** field count and value length. A single 16 KB text field costs ~240 ms of CPU per request on this machine; ~900 fields cost ~450 ms.
- At 5 VU the 12.6 KB body drops to 3–4 req/s and the WAF uses ~4 cores. One client sending such bodies can saturate this machine.
- More than 1,000 JSON fields exceeds `SecArgumentsLimit 1000`; rules 200004/200005 reject the request with 400 (fail-closed, as intended).
- **Which rules dominate this cost is unknown.** CPU profiling of Coraza on these bodies is required before drawing conclusions about the engine (R17).

### Interpretation

- **Inspection is CPU-bound, and the cost scales with the number of arguments.** Each JSON field becomes an ARGS entry that every CRS rule evaluates. A 0.5 KB JSON body costs ~7× more than a small GET.
- On this machine, CRS PL1 with this traffic mix saturates at **~190 req/s on 4 vCPU** (shared with the load generator). Doc 09 assumed a Stage 1 peak of ≤ 500 req/s. **That assumption is at risk for JSON-heavy sites** and must be re-measured on reference Linux hardware before sizing is final (risk R17).
- ADR-0002 criterion 6 (p95 overhead < 10 ms at PL1 for requests ≤ 16 KB): **met for small GETs, not met even for ~0.5 KB JSON POSTs on this machine, and missed by more than an order of magnitude at 12–16 KB (§4.3).**
- PL4 blocks the benign JSON POST: strict PLs require per-site tuning.

## 5. Status against the ADR-0002 go/no-go criteria

| # | Criterion | Status |
|---|-----------|--------|
| 1 | Reproducible build from pinned versions | ✅ |
| 2 | Full CRS loads at PL1–PL4 | ✅ |
| 3 | go-ftw within the published baseline | ✅ 0 failures (45 ignored, 34 with documented reasons) |
| 4 | Attack corpus blocked on h1/h2/h3 | ✅ |
| 5 | Reload stability, no unbounded memory | ✅ 1,000 reloads, plateau at ~65 MiB |
| 6 | p95 overhead < 10 ms at PL1 (≤ 16 KB) on reference hardware | ⚠️ **Not met for JSON bodies on the dev machine.** Needs reference hardware. |
| 7 | Maintenance and CVE status | ✅ (`docs/evidence/phase-0/connector-maintenance-review.md`) |

## Reproduce

```bash
CADDY_VERSION=v2.11.9 CORAZA_CADDY_VERSION=v2.6.2 XCADDY_VERSION=v0.4.7 bash poc/coraza-caddy/test.sh
bash poc/coraza-caddy/ftw/run.sh
bash poc/coraza-caddy/bench.sh
```
