# PROJECT_STATUS — resume point

Last updated: 2026-12-14. Current phase: **Phase 0** (do not start Phase 1 before `docs/phase0/12-phase0-acceptance-criteria.md` is fully checked).

## Last completed work

- Full repository audit: `docs/audit/` (PROJECT_CURRENT_STATE, IMPLEMENTATION_MATRIX, TECHNICAL_DEBT, SECURITY_FINDINGS, LICENSE_AUDIT, PERFORMANCE_AUDIT).
- JSON performance root cause located with a CPU profile, per-rule timing and an engine A/B (`poc/coraza-profile/`, evidence in `docs/evidence/phase-0/profiling/2026-12-14/`).
- Licence classification of all 164 Go modules in the PoC binary (`docs/evidence/phase-0/licenses/`).

## Tests run in this session (2026-12-14)

| Test | Result |
|---|---|
| `go vet` + build of `poc/coraza-profile` (normal and `-tags ruleprof`) | Pass |
| In-process Coraza timing, PL1, 4 shapes (dev machine) | Matches through-Caddy numbers (F1) |
| Per-rule timing, PL1 | 349 rules; no single rule > 15 % |
| Go `regexp` vs coraza-wasilibs, PL1, bench VM, 3 rounds | ×6 for a long field; ×0.71–1.19 otherwise |

## Tests pending

- go-ftw with coraza-wasilibs registered (detection parity) — **required before any engine change**.
- PL2–PL4, multipart and malicious-traffic profiles.
- NGINX + ModSecurity v3 benchmark with `bench-remote.sh`.
- Dedicated reference hardware run.

## Known problems

See `docs/audit/SECURITY_FINDINGS.md` (S-01 DoS via inspection cost is High) and `docs/KNOWN_LIMITATIONS.md`.

## Waiting on the project owner

1. Licence for the project's own code (`docs/audit/LICENSE_AUDIT.md` §6).
2. Approval of the proposed performance targets (`docs/audit/PERFORMANCE_AUDIT.md` §5).
3. Organization reviews P0-01, P0-02, P0-11.

## Lab

Proxmox VMs `DAVIEL-waf-bench` and `DAVIEL-waf-loadgen` (DHCP addresses, check them before use). The `DOCKER-USER` rule limiting port 8080 to the load generator is lost on reboot. Profiling binaries are in `~/prof` on the bench VM.

## Next concrete task

Build a variant of the PoC image that registers coraza-wasilibs and run `poc/coraza-caddy/ftw/run.sh` against it. Record failures versus the 0-failure baseline. Then prototype the length-based hybrid `@rx` operator and repeat go-ftw and the A/B.
