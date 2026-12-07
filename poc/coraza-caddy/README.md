# PoC — Caddy + coraza-caddy + OWASP CRS

Phase 0 validation for ADR-0002. **This is not production code.**

## What it checks

| Check | Acceptance criterion |
|-------|----------------------|
| Reproducible build with resolved and recorded versions (`out/versions.txt`) | P0-04 |
| The full CRS (embedded via `load_owasp_crs`) loads at PL1–PL4 | P0-05 |
| Two sites with independent modes: `block.test` (On) and `detect.test` (DetectionOnly) | P0-05 |
| Attack samples get 403 on the blocking site and 200 (logged) on the detection site. Benign requests get 200. Unknown Host gets 421. | P0-06 |
| 100 forced config reloads: no failure, memory before/after recorded, blocking still effective | 07 §1 criterion 5 |

Not covered yet (still open for Phase 0): the `go-ftw` CRS regression run, HTTP/2 + HTTP/3 parity, the k6 latency baseline (P0-09), and the connector maintenance review (P0-08).

## Run

```bash
bash poc/coraza-caddy/test.sh
```

Pin specific versions with `CADDY_VERSION=… CORAZA_CADDY_VERSION=… XCADDY_VERSION=… bash test.sh`. Results go to `out/` (git-ignored). Copy them to `RESULTS.md` and `docs/evidence/phase-0/` after a run.
