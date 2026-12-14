# Known Vulnerabilities and Limitations

Maintained continuously. Add an entry whenever a limitation is discovered, and do not remove one until it is fixed and the fix is verified.

| ID | Area | Limitation | Since | Status |
|----|------|-----------|-------|--------|
| L-001 | Availability | Stage 1 is a single WAF node, with no high availability. A proxy failure is an outage for all protected sites. | Phase 0 | Accepted (Stage 1) |
| L-002 | DDoS | Cannot mitigate volumetric attacks that saturate the Internet uplink. | Phase 0 | Accepted, use upstream mitigation |
| L-003 | Detection | Signature/anomaly WAFs have false negatives. CRS coverage is not complete protection. | Phase 0 | Inherent |
| L-004 | WebSockets | Only the upgrade request is inspected, not the frames. | Phase 0 | Inherent to design |
| L-005 | API authz | BOLA/IDOR only as risk indicators. Not detectable without application authorization context. | Phase 0 | Inherent |
| L-006 | Data plane | Technology decided 2026-12-14 (ADR-0002 option 1 + ADR-0008). Criterion 6 was replaced by per-shape targets (owner approval 2026-12-14). JSON with hundreds of fields still misses its target with every engine measured (+307 ms p95 for 904 fields vs ≤ 50 ms), and the numbers come from a shared hypervisor, not dedicated hardware. | Phase 0 | Decided, residual |
| L-009 | Detection | CRS at PL ≥ 2 produces false positives on ordinary text (e.g. 932236 on a plain search query). Sites must start at PL1 in detection mode and be tuned before raising the PL. | Phase 0 | Inherent, managed by rollout policy |
| L-011 | Proxy | Caddy ≥ 2.11.6 drops request header names containing `_` or `.`. They never reach CRS or the origin. Applications that depend on such headers will break. | Phase 0 | Inherent to Caddy (security fix) |
| L-012 | Rules | The CRS embedded in coraza-coreruleset (v4.25.0) lacks 5 security fixes. Production must load CRS from the pinned upstream release on disk, never via `load_owasp_crs`. | Phase 0 | Addressed in the PoC (CRS v4.25.2 LTS) |
| L-013 | Detection | CRS 4.25 LTS inspects XML attribute values only when `tx.crs_xml_attr_inspect=1` (GHSA-6jp8-c2w2-x7wr fix is opt-in). Without it, attacks inside XML attributes pass. Our policy sets it. | Phase 0 | Addressed in the PoC config |
| L-014 | Detection | Response-body rules (CRS 950–956) are inactive while response body inspection is off, which is the default for latency reasons. | Phase 0 | By design, opt-in per site |
| L-015 | Performance | Inspection cost grows with the number of request arguments. On the dev machine a 0.5 KB JSON POST (34 fields) adds ~25 ms median at PL1; a 16.5 KB single-text-field body adds ~240 ms and a 12.6 KB / 904-field body ~450 ms (1 client). A few clients sending such bodies can exhaust the CPU, which is also a denial-of-service vector until per-site body limits exist. Linux VMs with a separate load generator give the same per-request cost (±20 %) and ~230 req/s for 0.5 KB JSON on 4 vCPU at PL1 (shared hypervisor, indicative). Capacity on dedicated reference hardware is not yet known. Root cause (2026-12-14, `docs/audit/PERFORMANCE_AUDIT.md`): Go `regexp` NFA evaluation of large CRS PL1 patterns, repeated for every argument; no single rule dominates. Reduced with native RE2 (ADR-0008); the per-field cost (~0.3 ms per field at PL1) remains and is bounded per site. | Phase 0 | **Mitigated**, residual (R17) |
| L-016 | Build | The PoC Dockerfile uses an unpinned Go builder image (`golang:bookworm`), so rebuilds can use a different Go patch release (seen: go1.27.4 on Windows, go1.27.5 on Linux on 2026-12-11). Must be pinned by digest before Phase 1. | Phase 0 | **Open** |
| L-017 | Detection | An attack split across several JSON fields passes CRS (fields are evaluated separately); same in ModSecurity. | Phase 0 | Inherent to CRS, documented |
| L-018 | Availability | Under inspection overload a site answers 503 (`inspect_limit`) instead of queueing without bound. Legitimate clients may see 503 during an attack until per-client rate limiting (Phase 5) exists. | Phase 0 | By design (fail closed) |
| L-010 | Logging | Coraza's native log lines carry no hostname, so site attribution for detection-mode matches must come from the `waf_events` module. | Phase 0 | Design addressed (ADR-0005) |
| L-007 | Licenses | The license inventory is not yet re-verified against upstream for the pinned versions. | Phase 0 | **Open** |
| L-008 | Keys | The bundle signing key is stored as a file secret on the host (no HSM/TPM in Stage 1). | Phase 0 | Accepted (Stage 1) |
