# PROJECT_STATUS — resume point

Last updated: 2026-12-14. **Phase 0 complete**: all 12 criteria in `docs/phase0/12-phase0-acceptance-criteria.md` are checked with evidence (tag `phase-0-complete`). **Current phase: Phase 1, installable reverse proxy (not started).**

## Phase 0 outcome

- Data plane adopted: **Caddy v2.11.9 + coraza-caddy v2.6.2 + Coraza v3.8.1 + CRS v4.25.2**, plus:
  - an own native RE2 `@rx` operator;
  - the `inspect_limit` module;
  - per-site body, argument and depth limits, and read timeouts;
  - own rule 100100 (content-type confusion).

  Build: `poc/coraza-caddy/Dockerfile` (base images pinned by digest). Config: `poc/coraza-caddy/Caddyfile`. Rollback engine: `WAF_RX_ENGINE=go`. The pre-optimisation PoC is tag `phase0-poc-baseline`.
- Decisions: ADR-0001…0008 accepted. Per-shape targets replace ADR-0002 criterion 6, with owner approval (`docs/evidence/phase-0/owner-signoff-2026-12-14-performance-targets.md`).
- Organization reviews P0-01, P0-02, P0-10 and P0-11 approved (`docs/evidence/phase-0/organization-signoff-2026-12-14.md`). The signed minutes are not stored in the repo.
- Licences verified at source (`docs/evidence/phase-0/licenses/`). Excluded as category A: abuse.ch URLhaus/ThreatFox (paid for commercial use) and the public OSM tile servers.
- Final validation of the adopted image (`docs/evidence/phase-0/final-validation-2026-12-14/`):
  - test.sh: 108 pass / 3 fail (the 3 failures are the known L-009 case);
  - 1,000 reloads: stable;
  - go-ftw: 4,987 tests / 0 failures;
  - JSON corpus: 40/40;
  - DoS test: PASS.

## Residual items carried into later phases (not blockers of the Phase 0 gate)

| Item | Where tracked | Phase |
|---|---|---|
| JSON with hundreds of fields misses its approved target (+307 ms p95 for 904 fields). Small JSON is +11.0 ms vs ≤ 10 ms on a shared VM | PERFORMANCE_AUDIT §5, §10; R17; L-015 | Sizing on dedicated hardware: Phase 8 |
| Per-client rate limiting | L-018 | Phase 5 |
| Category B data sources (MaxMind, IPinfo, Feodo, Tor, FireHOL, ODbL) | `docs/evidence/phase-0/licenses/data-sources-2026-12-14.md` | Before Phases 3–4 adopt them |
| Licence for the project's own code (all rights reserved until decided) | LICENSE_AUDIT §6 | Before any distribution |
| go-ftw harness log-timing flakiness | TD-15 | Phase 1 CI |
| coraza-caddy v2.7.0 review | TD-16 | Phase 1 |

## Lab

Proxmox VMs `DAVIEL-waf-bench` (172.30.36.110) and `DAVIEL-waf-loadgen` (172.30.36.96). Addresses come from DHCP, so check them before use. The `DOCKER-USER` rule limiting port 8080 to the load generator is lost on reboot. Working copies on the bench VM: `~/final/` (validated tree), `~/wt/`, `~/prof/`.

## Next concrete task (Phase 1)

Create `deploy/` with a Docker Compose deployment of the adopted data plane:
- per-site configuration generated from a signed bundle (ADR-0003), using the limits and rules validated in Phase 0;
- TLS and certificate management;
- health checks;
- install, backup and restore scripts;
- a CI workflow: build, `go test -race`, go-ftw, JSON corpus, licence gate, SBOM.
