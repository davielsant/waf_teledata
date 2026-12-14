# ADR-0002 — Data-plane technology

**Status:** Accepted (engineering) — option 1, amended by [ADR-0008](0008-regex-engine-and-inspection-limits.md) · 2026-12-14. The deviation from criterion 6 for large JSON bodies awaits the project owner's sign-off (ADR-0008 §5). Proposed 2026-12-07.

**Context.** The spec prefers Caddy + Coraza + CRS, and requires a compatibility, maintenance and performance PoC before final selection.

**Options.**
1. Caddy v2 + coraza-caddy + Coraza v3 + CRS v4 (in-process Go, ACME built in, Go extension modules).
2. HAProxy + coraza-spoa (mature L7, SPOE hop, external ACME).
3. NGINX + ModSecurity v3 (most deployed CRS host, C/C++, OWASP-stewarded since 2024).

**Proposed decision.** Option 1, subject to the go/no-go criteria in `docs/phase0/07-technology-compatibility.md` §1.

**PoC progress (2026-12-08).** Caddy v2.11.9 / coraza-caddy v2.6.2 / Coraza v3.8.1 / CRS v4.25.2 LTS (from disk). Criteria 1–5 and 7 are met: functional matrix, go-ftw 0/4,987 failures, h1/h2/h3 parity, 1,000-reload soak, maintenance review. **Criterion 6 (latency) is not met for JSON bodies on the dev machine** (+25 ms median per 0.5 KB JSON POST (34 fields) at PL1, ~190 req/s saturation on 4 shared vCPU; 12–16 KB JSON bodies add ~240–450 ms with a single client, RESULTS.md §4.3). An indicative Linux run on a shared hypervisor with a separate load generator (2026-12-11, RESULTS.md §4.4) gives the same per-request cost (+17 ms p95 for 0.5 KB JSON, ~230 req/s on 4 vCPU), so the gap is in the engine and rules, not the dev environment. Profiling (2026-12-14, `docs/audit/PERFORMANCE_AUDIT.md`): ~65 % of CPU is Go `regexp` in `@rx`, spread over many PL1 rules. RE2 via coraza-wasilibs is ×6 faster on a long field but not faster on many short fields, and its detection parity is untested. The decision waits for go-ftw with an alternative regex engine, the NGINX + ModSecurity v3 comparison and a dedicated reference-hardware benchmark. The fallbacks that also use Coraza (HAProxy + coraza-spoa) would share the same engine cost. Only NGINX + ModSecurity v3 would change it, and it would need the same benchmark. See `poc/coraza-caddy/RESULTS.md`.

**Configuration constraints learned from the PoC (apply whatever the decision):** load CRS from the pinned upstream release, never `load_owasp_crs`. Set `tx.crs_xml_attr_inspect=1`. Keep `SecRxPreFilter Off` (it loses detections). Response body inspection stays opt-in per site.

**Consequences if accepted.** One binary, custom modules in Go, the same language as the control plane. We take on the risk of connector maintenance (R1) and may need to maintain a fork.

**Consequences if rejected.** Evaluate Option 2 first (Apache-2.0 Coraza engine retained, so the CRS behavior stays the same). Custom modules move to SPOE/Lua.

**Decision (2026-12-14).** Option 1, with the RE2 `@rx` operator and explicit per-site inspection limits of ADR-0008. Option 3 (NGINX + ModSecurity v3.0.17, same CRS 4.25.2, equivalent policy) was measured with the same harness and was 3–5× slower on every request shape, with the same CRS detection (including the same content-type confusion bypass). Option 2 (HAProxy + coraza-spoa) uses the same Coraza engine, so it would carry the same regex cost plus a SPOE hop; it was not measured separately.
