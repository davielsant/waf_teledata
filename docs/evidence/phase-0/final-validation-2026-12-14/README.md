# Final functional validation of the adopted data plane — 2026-12-14

- Image: `poc/coraza-caddy/Dockerfile` (adopted, ADR-0008) built by `test.sh` on the lab bench VM (Ubuntu 24.04, 4 vCPU).
- Build: go1.27.5 (builder pinned by digest), cgo RE2, Caddy v2.11.9, coraza-caddy v2.6.2, Coraza v3.8.1, CRS v4.25.2 (sha256 verified): `versions.txt`.
- Runtime: `WAF_RX_ENGINE=re2` (default), `Caddyfile` with `inspect_limit`, 1 MB body limit, read timeouts and rule 100100.
- No performance measurements in this pass (owner decision). Only functional and security tests.

| Test | Result | File |
|---|---|---|
| `test.sh` functional matrix PL1–PL4, both sites, unknown host, TLS h1/h2/h3 | 108 PASS / 3 FAIL. The 3 failures are `block.test benign-search` at PL2, PL3 and PL4 (known CRS false positive, L-009), identical to every previous run | `test-sh-report.txt` |
| Reload soak, 1,000 forced reloads | 48.8 MiB → 60.4 MiB, flat after ~400 reloads; post-soak SQLi still blocked | `test-sh-report.txt` |
| go-ftw CRS 4.25.2, 4,987 tests | Run 1: harness error before any test (`can't find log marker`, compose log-pipeline startup race, TD-15). Runs 2 and 3: **0 failures**, 45 ignored | `ftw-r1-harness-error.txt`, `ftw-r2.txt`, `ftw-r3.txt` |
| Own JSON corpus (40 cases) | **40/40**, 2 `observe` cases recorded (SSRF metadata blocked; split payload passes, L-017) | `corpus.jsonl`, `corpus.err` |
| DoS test (400 heavy requests, 60 parallel, limit 4) | **PASS**: 0 attacks answered 2xx, 304 × 503 = 304 refusals logged | `dos.txt` |
