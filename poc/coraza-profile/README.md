# coraza-profile — Phase 0 profiling harness

**Not production code.** Runs Coraza v3.8.1 + CRS in-process with the PoC's `block.test` configuration and the request shapes of `poc/coraza-caddy/k6/baseline.js`, to find where inspection time goes.

| File | Purpose |
|------|---------|
| `main.go` | Harness: timings, allocations, CPU profile, rule-range ablation (`-ablate-files`, `-ablate-ids`), engine A/B (`-wasilibs`) |
| `ruleprof/` | Profiling-only patch of Coraza that records wall time per rule. Applied to a copy of the module and used only with `-tags ruleprof -modfile=go.ruleprof.mod` |
| `ruleprof_on.go` / `ruleprof_off.go` | Per-rule dump when built with the tag, stub otherwise |

Results and method: `docs/audit/PERFORMANCE_AUDIT.md`. Raw evidence: `docs/evidence/phase-0/profiling/`.

Removing rules here is a measurement only. It is never a configuration change for the PoC or the product.
