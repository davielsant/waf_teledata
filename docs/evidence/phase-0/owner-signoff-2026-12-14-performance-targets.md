# Owner sign-off — per-shape performance targets

- Date: 2026-12-14
- Decision by: project owner (Daviel Santalla), in the development session, answering "Do you approve the per-shape latency targets instead of the 10 ms one?" with "Yes, approve".
- Scope: the targets in `docs/audit/PERFORMANCE_AUDIT.md` §5 replace ADR-0002 criterion 6 (p95 overhead < 10 ms at PL1 for requests ≤ 16 KB). Per-site argument, body and concurrency limits are mandatory (ADR-0008).

What the approval does **not** do:
- It does not mark the 904-field JSON case as passing. That case still misses its target (+307 ms p95 vs ≤ 50 ms) and stays an open residual (R17, L-015).
- It does not replace the measurement on dedicated reference hardware.
- It does not cover the other Phase 0 organizational items (P0-01, P0-02, P0-07, P0-10, P0-11).
