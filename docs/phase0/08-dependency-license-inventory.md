# 08 — Dependency License Inventory

Status: DRAFT — Phase 0.

> **Verification status (P0-07, 2026-12-14):** every software component below was verified at its upstream repository (licence file, version/tag and blob hash, check date): `docs/evidence/phase-0/licenses/upstream-software-licenses-2026-12-14.csv` (46 components, script `verify-upstream-licenses.sh`). The 164 Go modules of the data-plane binary: `poc-binary-go-modules-2026-12-14.csv`. Data-source terms: `data-sources-2026-12-14.md`. Components not yet adopted are recorded at their latest release and must be re-checked at the version pinned when adopted. A machine-generated SBOM (`sbom/`) replaces this table as the source of truth once product builds exist.

## 1. Runtime — mandatory

| Name | Version | License | Official source | Commercial restrictions | Ops requirements | Maintenance |
|------|---------|---------|-----------------|------------------------|------------------|-------------|
| Caddy | v2.x (pin in PoC) | Apache-2.0 | github.com/caddyserver/caddy | None (keep NOTICE) | Go build via xcaddy | Active |
| Coraza | v3.x (pin) | Apache-2.0 | github.com/corazawaf/coraza | None | In-process library | Active (OWASP) |
| coraza-caddy | v2.x (pin) | Apache-2.0 | github.com/corazawaf/coraza-caddy | None | Built into Caddy | **To verify** (risk R1) |
| OWASP CRS | v4.x (pin) | Apache-2.0 | github.com/coreruleset/coreruleset | None | Rule files, verify release signature | Active |
| Go toolchain | 1.2x (pin) | BSD-3-Clause | go.dev | None | Build only | Active |
| PostgreSQL | 17.x | PostgreSQL License | postgresql.org | None | Volume, backups | Active |
| Valkey | 8.x | BSD-3-Clause | github.com/valkey-io/valkey | None | Volume (AOF optional) | Active (Linux Foundation) |
| React | 18/19 | MIT | react.dev | None | Build only | Active |
| TypeScript | 5.x | Apache-2.0 | typescriptlang.org | None | Build only | Active |
| Vite | 6/7 | MIT | vitejs.dev | None | Build only | Active |
| Python | 3.12+ | PSF-2.0 | python.org | None | Container | Active |
| scikit-learn | 1.x | BSD-3-Clause | scikit-learn.org | None | CPU | Active |
| numpy / pandas | current | BSD-3-Clause | numpy.org / pandas.pydata.org | None | — | Active |
| golang-migrate | v4 | MIT | github.com/golang-migrate/migrate | None | — | Active |
| pgx (Go PG driver) | v5 | MIT | github.com/jackc/pgx | None | — | Active |
| chi (Go router) | v5 | MIT | github.com/go-chi/chi | None | — | Active |
| Docker Engine (Moby) | current | Apache-2.0 | docker.com / mobyproject.org | None for Engine on Linux. **Docker Desktop has paid tiers for large orgs (dev only).** | Linux host | Active |
| Docker Compose v2 | current | Apache-2.0 | github.com/docker/compose | None | — | Active |

## 2. Runtime — optional modules

| Name | License | Commercial note |
|------|---------|-----------------|
| Prometheus | Apache-2.0 | None |
| Grafana | **AGPL-3.0** | OK to run unmodified as a separate service. Modifying it and offering it to customers triggers AGPL source obligations. Review before Stage 2. |
| OpenSearch | Apache-2.0 | None. Resource-heavy. |
| Wazuh (integration target only) | GPL-2.0 | We only send it data. No linking. |
| MISP (integration target) | AGPL-3.0 | Separate service, integrated via API. No linking. |
| llama.cpp / Ollama | MIT | **Model weights carry their own licenses.** Review per model. |
| WireGuard | GPL-2.0 (kernel) | OS component |

## 3. Data sources (threat intel, geo) — terms read 2026-12-14

| Source | Terms | Category | Status |
|--------|-------|----------|--------|
| DB-IP Lite (Country/City/ASN) | CC BY 4.0, attribution to DB-IP.com | C | **Default GeoIP/ASN** |
| Spamhaus DROP (EDROP merged) | Free for any use; credit Spamhaus in products; ≤ 1 download/day | C | Candidate |
| IPinfo Lite | CC BY-SA 4.0 (ShareAlike) | B | Optional, isolated provider |
| MaxMind GeoLite2 | EULA: third-party disclosure needs prior written consent | B | **Not shipped**; customer-supplied only |
| abuse.ch URLhaus / ThreatFox | Commercial use may require a paid subscription (Spamhaus) | **A** | **Excluded** |
| abuse.ch Feodo Tracker | CC0 stated, conflicting clauses on derivatives/authentication | B | Not enabled until confirmed in writing |
| FireHOL blocklists (aggregator) | No repo licence; per-list terms | B | Evaluate each upstream list |
| Tor exit list | No published terms | B | Live scoring signal only, never redistributed |
| OpenStreetMap public tile servers | OSMF tile policy forbids distribution and bulk/offline use | **A** for our use | **Excluded**; self-hosted tiles or configurable provider |
| OpenStreetMap data | ODbL (ShareAlike on derived databases) | B | Self-hosted base maps after legal review |
| Search-engine crawler IP ranges (Google, Bing published JSON) | Not re-read | B | For allowlisting / verification |
| MISP communities | Per-community sharing terms (TLP) | B | Optional, per community |

Details and URLs: `docs/evidence/phase-0/licenses/data-sources-2026-12-14.md`.

## 3.1 Runtime additions for the selected engine (ADR-0008, verified 2026-12-14)

| Name | Version | License | Verification | Note |
|------|---------|---------|--------------|------|
| wasilibs/go-re2 (cgo mode) | v1.6.0 | MIT (wrapper), cre2 BSD-style | Module LICENSE and NOTICE.txt read | Only RE2 dependency linked; no WASM in cgo builds |
| Debian libre2-9 | 20220601+dfsg-1+b1 | BSD-3-Clause | Debian copyright file read | Ship the copyright file in the image |
| gcr.io/distroless/cc-debian12 | tag (pin by digest) | glibc LGPL-2.1+, libstdc++/libgcc GPL-3.0 + GCC Runtime Library Exception | Debian copyright files | Runtime base for the cgo build |

## 3.2 Runtime additions in Phase 2 (verified 2026-12-14)

| Name | Version | License | Verification | Note |
|------|---------|---------|--------------|------|
| PostgreSQL (official image `postgres:17-bookworm`) | 17.12, pinned by digest | PostgreSQL License | Upstream COPYRIGHT at REL_17_12 (P0-07 CSV) | Event store |
| golang-migrate (`migrate/migrate`) | v4.20.1, pinned by digest | MIT | P0-07 CSV | One-shot migrations |
| jackc/pgx v5 + pgpassfile, pgservicefile, puddle | v5.11.0 / v1.0.0 / 2024-06 / v2.2.2 | MIT | Module LICENSE files (`docs/evidence/phase-2/2026-12-14/controlplane-go-modules-licenses.csv`) | Ingestor driver |
| golang.org/x/sync, x/text | v0.17.0 / v0.29.0 | BSD-3-Clause | same CSV | Indirect |

## 3.3 Additions in Phase 3 (verified 2026-12-14)

| Name | Version | License | Verification | Note |
|------|---------|---------|--------------|------|
| golang.org/x/crypto (argon2) | v0.57.0 | BSD-3-Clause | Module LICENSE file | Password hashing (API) |
| golang.org/x/sys | v0.48.0 | BSD-3-Clause | Module LICENSE file | Indirect |
| React, react-dom, scheduler, loose-envify, js-tokens | 18.3.1 / 18.3.1 / 0.23.2 / 1.4.0 / 4.0.0 | MIT | `package-lock.json` license fields (`docs/evidence/phase-3/2026-12-14/web-npm-licenses.csv`) | Only packages shipped in the UI bundle |
| Vite, TypeScript, @vitejs/plugin-react and their tree (109 packages) | 5.4.11 / 5.6.3 / 4.3.4 | MIT, Apache-2.0, ISC, BSD-3-Clause; caniuse-lite CC-BY-4.0 | same CSV | Build time only, not shipped |
| Node.js image `node:22.12.0-bookworm` | pinned by digest | MIT (Node.js) | Upstream LICENSE | Build stage only |

## 3.4 Phase 4 (verified 2026-12-15)

No new code dependencies: `waf_intel` uses Caddy and zap (already listed), and `intel-worker` uses the Go standard library and pgx.

Data sources enabled by default follow §3: Spamhaus DROP (C, attribution shown in the dashboard), Tor bulk exit list (B, live score signal only, never redistributed). Googlebot and Bingbot ranges ship disabled (B, terms not re-read). abuse.ch stays excluded.

## 3.5 Phase 5 (verified 2026-12-15)

No new dependencies: `wafbehavior` uses Caddy, zap and the standard library. k6 (AGPL-3.0, §4) runs only as a test tool from the load generator.

## 3.6 Phase 6 (verified 2026-12-15)

No new dependencies. The learning engine is written in Go (ADR-0013), so Python, scikit-learn and numpy/pandas (§1) are not adopted.
- `waf-learn` links Coraza v3.8.1 (Apache-2.0), go-re2 v1.6.0 in cgo mode (MIT; system libre2, no WebAssembly, §3.1) and pgx v5.11.0 (MIT): all already listed.
- The `learning` image reuses the proxy's pinned bases (`golang:1.27.5-bookworm` builder, `distroless/cc-debian12` runtime, Debian `libre2-9` with its copyright file) and the checksum-verified CRS 4.25.2 release (Apache-2.0).
- The replay corpora (`learning/corpus/*.json`) are written by the project. The attack strings are generic public test payloads.

## 3.7 Phase 7 (verified 2026-12-15)

No new dependencies:
- **OpenAPI validation:** `dataplane/apischema` is written with the Go standard library (JSON, RE2 `regexp`). No OpenAPI library is linked.
- **Challenges:** `wafbehavior` uses the standard library (HMAC-SHA-256, `crypto/rand`). The challenge page runs the browser's own Web Crypto API.
- **Response engine:** runs in the API with pgx.
- **No third-party CAPTCHA or bot service** (rule 5).
- **No LLM** (ADR-0014).

## 3.8 Phase 8 (verified 2026-12-15)

**Runtime base images moved to Debian 13.** The vulnerability scan (`docs/audit/SECURITY_AUDIT_PHASE8.md`) found HIGH glibc and OpenSSL findings in the Debian 12 distroless base, with no rebuilt Debian 12 image available.
- **Images.** `distroless/cc-debian13` and `static-debian13` at runtime; `golang:1.27.5-trixie` as builder for the cgo images (proxy, learning). All pinned by digest.
- **`libre2-11`** (BSD-3-Clause, Debian 13) replaces `libre2-9`. It links the **Abseil** shared libraries (`libabsl20240722`, Apache-2.0). They are copied into the images with their Debian copyright files.
- **Go modules raised to fixed versions:**
  - `golang.org/x/net` v0.64.0, `golang.org/x/crypto` v0.60.0, `github.com/klauspost/compress` v1.20.2 (BSD-3-Clause, BSD-3-Clause and BSD-3-Clause/MIT);
  - OpenTelemetry v1.47.0 (Apache-2.0).

  The licences are unchanged.
- **Web build tool** `vite` 6.4.6 (MIT, build only).

## 3.9 Phase 9 (verified 2026-12-16)

No new dependencies:
- **Pull mode, node tokens, archives:** `waf-agent` and the API use the Go standard library (`net/http`, `archive/tar`, `compress/gzip`, `crypto/sha256`, `crypto/x509`).
- **Usage metering:** `wafbehavior` (standard library) and the ingestor (pgx, already listed).
- **Dashboard pages** (Platform, Usage): React 18.3.1, already listed. No charting library.
- **No billing, licensing or metering service** (rule 5): usage records stay in the operator's PostgreSQL.

## 3.10 Phase 10, stage 1 (verified 2026-12-16)

No new component:
- **Coraza** v3.8.1 → **v3.8.2** (Apache-2.0, same licence).
- **libinjection-go** v0.3.3 → **v0.3.7** (BSD-3-Clause). It was already linked by Coraza (`@detectSQLi`, `@detectXSS`); `rxengine` now calls it directly for the cross-field operator.
- **Test data:** `dataplane/caddy/rxengine/testdata/crs-rx-patterns.txt` holds the `@rx` patterns of OWASP CRS 4.25.2 (Apache-2.0), with its attribution in the file header.
- **Benchmark harness** (`tests/perf`): the same Coraza, sitecfg and rxengine; not shipped.

## 3.11 Phase 10, stage 2 (verified 2026-12-17)

- **goccy/go-yaml v1.19.2** (MIT, licence read from the module): now a direct dependency of `controlplane` for converting OpenAPI YAML documents. It was already linked into the proxy and the learning engine through Coraza. Anchors and aliases are refused before decoding.
- **WebSocket frames:** handled by the project's own code (standard library). No WebSocket library is added.

## 3.12 Phase 10, stage 4 (verified 2026-12-22)

No new dependency. Shared behaviour state (ADR-0018) uses JSON files, the agent's existing HTTP channel and the API's in-memory store (standard library). Valkey, the Phase 0 candidate for shared state, is **not** adopted. The challenge key is a secret file like the others.

## 3.13 Phase 10, stage 5 (verified 2026-12-22)

No new dependency. The shadow stage, exclusion watch and per-site thresholds (ADR-0019) use the existing Go modules (pgx, Coraza) and the standard library; the dashboard changes use React 18.3.1, already listed.

## 3.14 Phase 10, stage 6 (verified 2026-12-22)

New dependency of `controlplane` (security keys and passkeys, ADR-0020). Licences read from each module's licence file:

| Module | Version | Licence |
|---|---|---|
| github.com/go-webauthn/webauthn | v0.18.2 | BSD-3-Clause |
| github.com/go-webauthn/x | v0.3.1 | BSD-3-Clause |
| github.com/fxamacker/cbor/v2 | v2.9.4 | MIT |
| github.com/x448/float16 | v0.8.4 | MIT |
| github.com/go-viper/mapstructure/v2 | v2.5.0 | MIT |
| github.com/golang-jwt/jwt/v5 | v5.3.1 | MIT |
| github.com/google/go-tpm | v0.9.8 | Apache-2.0 |
| github.com/google/uuid | v1.6.0 | BSD-3-Clause |
| github.com/tinylib/msgp | v1.6.4 | MIT |
| github.com/philhofer/fwd | v1.2.0 | MIT |

All permissive, compatible with commercial distribution; no service is contacted (attestation is not verified against the FIDO metadata service). PostgreSQL TLS uses the image's OpenSSL and `openssl` on the host for the private CA (already required by `install.sh`). The lab's software authenticator (`tests/phase10/softkey`) uses the standard library only.

## 3.15 Phase 10, stage 7 (verified 2026-12-23)

Optional image `waf-teledata/keepalived` (shared service address between data-plane nodes, ADR-0021, `deploy/ha.yaml`). Licences read from the packages' copyright files in the built image:

| Component | Version | Licence | Use |
|---|---|---|---|
| debian:trixie-slim | digest `sha256:faa19aad…48979` | DFSG (per package) | base image |
| keepalived | 2.3.3-1 (Debian 13) | GPL-2.0-or-later | VRRP, run as its own process; not linked with or modified by the product |
| iproute2 | 6.15.0-1 (Debian 13) | GPL-2.0 | `ip`, used by the entry script to find the interface |

Neither is linked into the product: they run unmodified in their own container (mere aggregation), like PostgreSQL. The image is optional (single-node installations do not use it) and contacts no service. `waf-start` and `waf-ready` are the project's own code, standard library only.

## 4. Test / dev tools (not shipped)

| Name | License | Note |
|------|---------|------|
| OWASP ZAP | Apache-2.0 | |
| OWASP Juice Shop | MIT | Test target only, never exposed |
| OWASP WebGoat | GPL-2.0 | Test target only |
| OWASP crAPI | Apache-2.0 | Test target only |
| go-ftw | Apache-2.0 | CRS regression runner |
| k6 | **AGPL-3.0** | Used as a tool, not distributed or modified, so no obligation |
| Syft / Grype | Apache-2.0 | SBOM / vulnerability scanning |
| Trivy | Apache-2.0 | Image scanning |
| govulncheck (v1.11.0 in CI) | BSD-3-Clause | Go vulnerability reachability analysis (`tests/phase8/vulncheck.sh`) |
| quic-go | MIT | HTTP/3 test client in the PoC (`h3client/`). Also an indirect dependency of Caddy. |
| albedo (coreruleset) | To verify | Echo backend for go-ftw (container image, test only) |
| coraza-wasilibs v0.3.0 | Apache-2.0 (module LICENSE read 2026-12-14) | Profiling harness only (`poc/coraza-profile`). Not used by the product: its `rx` operator was ported to `rxengine/re2.go` |
| OWASP Juice Shop v20.5.0 (bkimminich/juice-shop, pinned by digest) | MIT (GitHub licence API, 2026-12-14) | Lab test target only, reachable only through the WAF |
| Pebble + pebble-challtestsrv v2.10.3 | MPL-2.0 (GitHub licence API, 2026-12-14) | ACME test CA in the lab overlay only, unmodified, pinned by digest |
| ShellCheck v0.11.0 (koalaman/shellcheck-alpine) | GPL-3.0 (tool) | CI / local linting only, never distributed |
| actions/checkout v7.0.1, actions/setup-go v7.1.0 | MIT | CI only, pinned by commit SHA |
| owasp/modsecurity-crs:4.25-nginx-202612090212-lts | libmodsecurity Apache-2.0, nginx BSD-2 (per upstream, files not read) | Engine comparison only (`poc/modsecurity`) |
| wasilibs/go-re2 v1.6.0, go-aho-corasick v0.6.0, go-libinjection v0.5.0 | MIT wrappers; embedded WASM code (RE2, cre2, libc++, Rust aho-corasick, libinjection) has its own licences, notices incomplete | Profiling only. **Category B** until every embedded notice is confirmed (`docs/audit/LICENSE_AUDIT.md` §3) |
| tetratelabs/wazero v1.12.0 | Apache-2.0 (module LICENSE read 2026-12-14) | WASM runtime used by wasilibs. Profiling only |
| alpine, debian-slim images | Mixed (distribution packages) | Test harness helper containers only |

## 5. Policy

- Allowed without review: Apache-2.0, MIT, BSD-2/3, ISC, PostgreSQL, PSF, MPL-2.0 (file-level copyleft, unmodified).
- Review required: LGPL, GPL, AGPL, SSPL, BUSL, Elastic License, "source-available", and any data license with "non-commercial".
- Forbidden as a mandatory dependency: SSPL, BUSL, Elastic License, anything that requires a paid subscription to function.
- `sbom/` holds the CycloneDX SBOM generated by Syft per image. CI fails on a new dependency with a license outside the allow-list.
