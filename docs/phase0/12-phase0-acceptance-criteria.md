# 12 — Phase 0 Acceptance Criteria

Phase 0 is complete when **every** item is checked, with evidence linked. Status is tracked here.

| ID | Criterion | Evidence | Status |
|----|-----------|----------|--------|
| P0-01 | Executive architecture, component architecture, network topology, data flow and DB schema documents reviewed by the organization's security and network owners | Sign-off note in `docs/evidence/phase-0/` | ☐ Drafted, awaiting review |
| P0-02 | Threat model covers every trust boundary in 02/03, with a control or an accepted residual risk per threat | `06-threat-model.md` + review | ☐ Drafted |
| P0-03 | ADRs exist for: data-plane technology, config distribution, fail-closed policy, event pipeline, tenancy model, learning isolation | `docs/adr/` | ☐ Drafted (ADR-0002 pending PoC) |
| P0-04 | Coraza-Caddy PoC **built** reproducibly from pinned versions, with versions recorded | `poc/coraza-caddy/RESULTS.md` | ☑ 2026-12-07: Caddy v2.11.9, coraza-caddy v2.6.2, Coraza v3.8.1, CRS v4.25.0 |
| P0-05 | PoC: the full CRS loads at PL1–PL4 with no errors. Two virtual sites with independent modes (detection vs blocking) behave correctly. | RESULTS.md test log | ☑ 2026-12-07 |
| P0-06 | PoC: the attack sample set (SQLi, XSS, LFI, RCE, scanner UA, path traversal) is blocked in blocking mode and logged-but-passed in detection mode. Benign requests pass. | Automated `poc/coraza-caddy/test.sh` output | ☑ 2026-12-08: 8/8 attacks at all PL and over h1/h2/h3. Benign requests pass at PL1 (FP at PL ≥ 2 documented, L-009). go-ftw: 4,987 tests, 0 failures. |
| P0-07 | Every dependency in the license inventory is verified at the upstream source (license file + version + date) | Updated `08-…md`, verification column | ☐ |
| P0-08 | The connector maintenance check is done (last release/commit dates, open critical issues, CVEs) and the ADR-0002 decision is recorded (GO / fallback) | ADR-0002 status → Accepted | ◐ Review done 2026-12-08 (`docs/evidence/phase-0/connector-maintenance-review.md`): criterion met. ADR decision waits for the remaining tests. |
| P0-09 | A first latency baseline (PoC, k6): proxy-only vs detection vs blocking at PL1, with hardware recorded. No capacity claims beyond what was measured. | RESULTS.md | ◐ Dev-machine baseline done 2026-12-08 (GET +3.6 ms, 0.5 KB JSON +25 ms median, ~190 req/s on 4 shared vCPU). 2026-12-11: indicative Linux run on a shared Proxmox host, separate load generator (RESULTS.md §4.4): GET +2.6 ms p95, 0.5 KB JSON +17 ms p95, ~230 req/s on 4 vCPU at PL1. **Dedicated reference hardware run still required** (R17). |
| P0-10 | Test methodology document: corpora, tools, environments, pass thresholds per phase | `docs/testing/methodology.md` | ☐ Drafted |
| P0-11 | Organization answers to the open questions (07 §5), or explicit acceptance of the defaults | Evidence note | ☐ |
| P0-12 | Repository skeleton, CLAUDE.md, KNOWN_LIMITATIONS, risk register, and the initial Git checkpoint | `git log` | ☐ In progress |
