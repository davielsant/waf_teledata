# ADR-0002 — Data-plane technology

**Status:** Proposed — **decision blocked on the PoC** (`poc/coraza-caddy/`) · 2026-12-07

**Context.** The spec prefers Caddy + Coraza + CRS, and requires a compatibility, maintenance and performance PoC before final selection.

**Options.**
1. Caddy v2 + coraza-caddy + Coraza v3 + CRS v4 (in-process Go, ACME built in, Go extension modules).
2. HAProxy + coraza-spoa (mature L7, SPOE hop, external ACME).
3. NGINX + ModSecurity v3 (most deployed CRS host, C/C++, OWASP-stewarded since 2024).

**Proposed decision.** Option 1, subject to the go/no-go criteria in `docs/phase0/07-technology-compatibility.md` §1.

**PoC progress (2026-12-07).** The functional matrix passed on Caddy v2.11.9 / coraza-caddy v2.6.2 / Coraza v3.8.1 / CRS v4.25.0. No blocker was found. Open: go-ftw, h2/h3, a 1,000-reload soak, latency on reference hardware, and the maintenance review. See `poc/coraza-caddy/RESULTS.md`.

**Consequences if accepted.** One binary, custom modules in Go, the same language as the control plane. We take on the risk of connector maintenance (R1) and may need to maintain a fork.

**Consequences if rejected.** Evaluate Option 2 first (Apache-2.0 Coraza engine retained, so the CRS behavior stays the same). Custom modules move to SPOE/Lua.
