# Known Vulnerabilities and Limitations

Maintained continuously. Add an entry whenever a limitation is discovered, and do not remove one until it is fixed and the fix is verified.

| ID | Area | Limitation | Since | Status |
|----|------|-----------|-------|--------|
| L-001 | Availability | Stage 1 is a single WAF node, with no high availability. A proxy failure is an outage for all protected sites. | Phase 0 | Accepted (Stage 1) |
| L-002 | DDoS | Cannot mitigate volumetric attacks that saturate the Internet uplink. | Phase 0 | Accepted, use upstream mitigation |
| L-003 | Detection | Signature/anomaly WAFs have false negatives. CRS coverage is not complete protection. | Phase 0 | Inherent |
| L-004 | WebSockets | Only the upgrade request is inspected, not the frames. | Phase 0 | Inherent to design |
| L-005 | API authz | BOLA/IDOR only as risk indicators. Not detectable without application authorization context. | Phase 0 | Inherent |
| L-006 | Data plane | The technology choice (ADR-0002) is not yet validated. The PoC has not been run. | Phase 0 | **Open** |
| L-007 | Licenses | The license inventory is not yet re-verified against upstream for the pinned versions. | Phase 0 | **Open** |
| L-008 | Keys | The bundle signing key is stored as a file secret on the host (no HSM/TPM in Stage 1). | Phase 0 | Accepted (Stage 1) |
