# Connector Maintenance Review (P0-08)

**Date:** 2026-12-08 · **Source:** GitHub REST API (repos, releases, commits, contributors, security advisories), queried on the date above.

## 1. Activity

| Project | Archived | Last push | Recent releases | Open issues+PRs |
|---------|----------|-----------|-----------------|-----------------|
| corazawaf/coraza-caddy | No | 2026-12-07 | v2.6.2 (2026-10-08), v2.6.1 (09-09), v2.6.0 (08-25), v2.5.0 (04-12), v2.4.0 (03-31), v2.3.0 (03-28) | 11 |
| corazawaf/coraza | No | 2026-12-08 | v3.8.1 (2026-10-02), v3.8.0 (09-30), v3.7.0 (04-06), v3.6.0 (03-31) | 156 |
| caddyserver/caddy | No | 2026-12-02 | v2.11.9 (2026-11-05), v2.11.8 (11-04), v2.11.7 (10-03), v2.11.6 (10-01) | 363 |
| coreruleset/coreruleset | No | 2026-12-08 | v4.31.0 (2026-11-23), v4.30.0 (10-02), **v4.25.2 LTS** (10-02), v4.25.1 LTS (07-02) | 144 |
| corazawaf/coraza-coreruleset | No | — | **v4.25.0 (2026-03-30), the latest** | 4 |

coraza-caddy: 55 commits since 2026-06-01. Human authors in that window: fzipi, hnakamur, boecks, plus Renovate, Copilot and the release bot. All-time top human contributors: jptosso (56), jcchavezs (25), fzipi (23), M4tteoP (15). License is Apache-2.0 on all five repositories.

**Assessment:** the connector is actively maintained, with 6 releases in 2026 and a release within 2 months of review. It follows Caddy security releases quickly: its upstream ftw config already accounts for the Caddy 2.11.6 header-name change. The human maintainer base is small (bus-factor risk R1 remains). Criterion 07 §1 #7 (a release in the last 12 months, no unpatched critical CVE) is **met**.

## 2. Security advisories vs the PoC build

| Component | PoC version | Advisories published since 2026-06 | Unpatched in the PoC version? |
|-----------|-------------|------------------------------------|-------------------------------|
| coraza-caddy | v2.6.2 | none published | — |
| Coraza | v3.8.1 | 12 (2 high), all fixed in 3.8.0 or 3.8.1 | **No**. 3.8.1 is the minimum safe version. Several were WAF bypasses (argument-limit drop, JSON key collision, urlencoded Content-Type parameters, jsDecode). |
| Caddy | v2.11.9 | 11, fixed in ≤ 2.11.8 | **No**. The relevant high one is host/authority dot-segment escape (GHSA-r766-rf9f-588h, fixed in 2.11.8). |
| **CRS embedded by `load_owasp_crs`** (coraza-coreruleset v4.25.0) | 4.25.0 | **5 advisories, 3 high**: GHSA-f5qm-3h4p-8qhg (ReDoS, high), GHSA-6jp8-c2w2-x7wr (XML attribute bypass, high), GHSA-89h9-2j8h-9gp2 (charset allow-list bypass, high), GHSA-575j-qr6p-9763 (path-based command injection bypass), GHSA-qmx4-jfcv-fgww (922100 bypass) | **Yes.** Fixed in CRS 4.25.1 / 4.25.2 LTS, but coraza-coreruleset has not released since 2026-03-30. |

## 3. Decisions taken

1. **Do not use `load_owasp_crs` (the embedded CRS).** Load CRS from the pinned upstream release on disk instead, verifying the SHA-256 against the GitHub release asset digest. The PoC now uses CRS **v4.25.2 LTS** (`coreruleset-4.25.2-minimal.tar.gz`, sha256 `a2d4b2a5…0d87e`). This matches the design (`rules/official/`).
2. **Minimum versions:** Coraza ≥ 3.8.1, Caddy ≥ 2.11.8. Enforce them in the build (Phase 1 CI check with `govulncheck` plus a version floor).
3. **CRS line:** track the **4.25.x LTS** branch for production stability. Evaluate 4.31.x in testing.
4. **Watch for advisories:** subscribe to the security advisories of these four repositories (an operational task for Phase 8 runbooks).

## 4. Other compatibility notes found

- **Caddy ≥ 2.11.6 drops request header names containing `_` or `.`** (GHSA-49wc-4hcv-v58q). Some CRS rules (933110, 933220, 944140 file-upload header checks) therefore never see such headers. The headers are dropped before proxying too, so this is **not** a bypass to the origin, but it is a behavior difference that applications relying on underscore headers would notice. Recorded in KNOWN_LIMITATIONS.
- Upstream's ftw configuration skips 34 CRS regression tests for coraza-caddy, each with a stated reason: Go `net/http` behavior differences, upstream CRS issues, the header-name drops above, and 10 marked "to be investigated". Our go-ftw run reuses that list and reports separately anything beyond it.
- Coraza's `coraza.conf-recommended` enables **response body inspection** by default (`SecResponseBodyAccess On`). The PoC now sets it Off explicitly, matching ADR/design (opt-in per site).
