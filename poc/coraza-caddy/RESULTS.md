# PoC Results — Caddy + coraza-caddy + OWASP CRS

**Run date:** 2026-12-07 · **Runner:** `test.sh` · **Raw evidence:** [`docs/evidence/phase-0/poc-coraza-caddy/`](../../docs/evidence/phase-0/poc-coraza-caddy/)

## Environment

| Item | Value |
|------|-------|
| Host | Windows 10 dev workstation, Docker Desktop 29.10.1, WSL2 kernel 6.18.58.1, 4 vCPU / 7.7 GiB for the Docker VM |
| Image | `waf-poc-coraza-caddy` `sha256:150d9cf3…8da8` (distroless static, non-root) |
| Go | 1.27.4 |
| Caddy | v2.11.9 |
| coraza-caddy | v2.6.2 |
| Coraza | v3.8.1 |
| CRS | v4.25.0 (embedded via `coraza-coreruleset` v4.25.0) |
| libinjection-go | v0.3.3 |
| xcaddy | v0.4.7 |

Versions were the latest GitHub releases on the run date, and are recorded from `caddy build-info` in `versions.txt`.

> This is a dev workstation, **not** reference hardware. No latency or throughput figures are drawn from this run.

## Results — 88 PASS / 3 FAIL

| Check | Result |
|-------|--------|
| Reproducible build from resolved versions | ✅ Built cleanly, no module conflicts |
| Full CRS loads at PL1, PL2, PL3, PL4 | ✅ No load errors at any level |
| Independent per-site modes (`block.test` On, `detect.test` DetectionOnly) in one process | ✅ |
| Attack samples blocked (403) on the blocking site: SQLi query, SQLi in a JSON body, XSS query, XSS form body, LFI/traversal, command injection, scanner UA | ✅ 7/7 at every PL |
| The same attacks pass (200) **and are logged** on the detection site | ✅ 7/7 at every PL. At PL1, 14 transactions had rule warnings and 7 were denied, so the 7 detection-site transactions were logged but not blocked. |
| Benign `GET /` → 200 on both sites | ✅ all PL |
| Unknown Host → 421 (no default proxying) | ✅ all PL |
| 100 forced config reloads (rebuilds both WAF instances + full CRS) | ✅ 0 failures, 70 s total (~0.7 s/reload). Memory 49.1 → 59.4 MiB. Blocking still effective afterward. |
| **Benign search `q=red shoes size 42` on the blocking site** | ❌ **403 at PL2, PL3, PL4** (200 at PL1) |

## Findings

1. **False positive at PL ≥ 2: rule 932236** (Unix command injection, "command without evasion") fires on ordinary words in a search string. At PL4, 920273 (strict character set) adds to the score as well. This is the expected CRS trade-off at higher paranoia levels, and it confirms the rollout policy: start sites at **PL1 in detection mode**, raise the PL only with tuned, narrowly scoped exclusions (risk R2).
2. **Coraza's per-rule log lines carry no hostname** (`[hostname ""]`). Only the connector's summary line "WAF rule violation detected" names the host, and it appears only on blocked requests. Site attribution for detection-mode events must therefore come from our own `waf_events` module (already in the design, ADR-0005). The Coraza log text is not suitable as the event source.
3. **Memory grew by +10 MiB over 100 reloads.** One sample cannot distinguish a leak from heap growth that Go's garbage collector simply hasn't returned yet. A longer soak (1,000+ reloads, multiple samples, `GODEBUG=gctrace`) is needed before criterion 5 is fully met.
4. **Windows dev note:** Git Bash path conversion breaks container paths. The script sets `MSYS_NO_PATHCONV=1`.

## Still open for ADR-0002 (go/no-go)

| Item | Criterion | Status |
|------|-----------|--------|
| `go-ftw` CRS regression run vs the published Coraza baseline | 07 §1 #3 | ☐ Not run |
| HTTP/2 and HTTP/3 parity (TLS listener needed) | 07 §1 #4 | ☐ Not run (PoC is HTTP/1.1 only) |
| 1,000-reload soak with a memory trend | 07 §1 #5 | ◐ 100 reloads done |
| k6 latency baseline on reference Linux hardware: off / detection / blocking | 07 §1 #6, P0-09 | ☐ Not run |
| Connector maintenance review (release/commit cadence, issues, CVEs) | 07 §1 #7, P0-08 | ☐ Not done |

**Interim assessment:** no blocker found. The functional behavior required for per-site detection/blocking with the full CRS works on current releases. ADR-0002 stays **Proposed** until the open items close.
