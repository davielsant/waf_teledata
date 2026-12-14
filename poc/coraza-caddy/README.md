# PoC — Caddy + coraza-caddy + OWASP CRS

Phase 0 validation for ADR-0002. **This is not production code.** Results are in [RESULTS.md](RESULTS.md).

## Contents

| Path | Purpose |
|------|---------|
| `Dockerfile` | **Adopted build (ADR-0008)**: xcaddy build of Caddy + coraza-caddy + own modules `rxengine` and `inspectlimit`, RE2 linked natively (`RX_BUILD=cgo`, default), base images pinned by digest. Fetches the pinned CRS release (sha256-checked) to `/etc/caddy/crs`. `WAF_RX_ENGINE=re2` (default) or `go` (rollback) |
| `Caddyfile` | `block.test` (On) and `detect.test` (DetectionOnly) on 8080 (HTTP) and 8443 (TLS h1/h2/h3), plus `nowaf.test` (benchmark baseline only) and a stand-in origin. Per site: `inspect_limit`, 1 MB body limit, own rules; server read timeouts |
| `coraza.conf-recommended` | Vendored from Coraza v3.8.1 (Apache-2.0). Overrides live in the Caddyfile. |
| `test.sh` | Functional matrix at PL1–PL4, TLS protocol parity at PL1, reload soak with memory sampling (`RELOADS`, default 1000) |
| `h3client/` | Small Go client for HTTP/1.1, HTTP/2 and HTTP/3 that asserts the negotiated protocol |
| `ftw/` | CRS go-ftw regression harness against our image (adapted from coraza-caddy v2.6.2, Apache-2.0). `FTW_CADDYFILE=Caddyfile.prefilter` runs the experimental pre-filter variant. |
| `bench.sh`, `k6/` | k6 latency baseline: no WAF / detection / blocking at PL1 and PL4. `MODE=get|post|mixed`, `VUS`, `DURATION`, `ITEMS`/`PAD` (JSON body shape). k6 shares the WAF's CPUs: relative numbers only. |
| `bench-remote.sh` | Reference-hardware benchmark, run from a separate load generator over SSH. Guide: `docs/operations/reference-benchmark-host.md`. `IMG` and `WAF_RX_ENGINE` select the image and the regex engine |
| `rxengine/` | Own `@rx` operator on RE2 (go-re2, cgo → libre2), selected at start-up with `WAF_RX_ENGINE=go\|re2`. Differential tests against Go `regexp` |
| `inspectlimit/` | Own Caddy module: per-site limit of concurrent inspections; 503 + log when full, never uninspected |
| `teledata-rules.conf` | Own rules: 100100 rejects JSON bodies declared as forms (content-type confusion bypass) |

## Run

```bash
CADDY_VERSION=v2.11.9 CORAZA_CADDY_VERSION=v2.6.2 XCADDY_VERSION=v0.4.7 bash poc/coraza-caddy/test.sh
bash poc/coraza-caddy/ftw/run.sh
bash poc/coraza-caddy/bench.sh
```

Results go to `out/` (git-ignored). Copy the relevant files to `docs/evidence/phase-0/poc-coraza-caddy/` after a run. Everything binds to 127.0.0.1 or runs on internal Docker networks.
