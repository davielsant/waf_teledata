# License Audit

Date: 2026-12-14. This is an engineering verification of licence files, **not legal advice**. Anything marked "not verified" must not be treated as approved.

Categories (from the audit brief): **A** paid commercial licence required → excluded · **B** commercial terms unclear → isolate, document, no approval · **C** free commercial use confirmed → preferred.

## 1. Method and limits

- Go modules: each `module@version` was downloaded with `go mod download` and its LICENSE/COPYING file classified by text (`docs/evidence/phase-0/licenses/classify-go-module-licenses.sh`). The classifier is a keyword heuristic: it identifies the licence family, not every clause. Modified or dual licences need a manual read.
- Other components: the licence file shipped in the artefact we use (e.g. the CRS release tarball) was read.
- Not verified in this pass: anything only reachable on a website (terms of service, data licences, tile usage policies). Those stay category B until checked at the official source, with the date and URL recorded.

## 2. PoC binary (Caddy v2.11.9 + coraza-caddy v2.6.2 + Coraza v3.8.1): 164 Go modules

Source: every `dep` line of `docs/evidence/phase-0/poc-coraza-caddy/versions.txt`. Result: `docs/evidence/phase-0/licenses/poc-binary-go-modules-2026-12-14.csv`.

| Licence | Modules | Category |
|---|---|---|
| Apache-2.0 | 73 | C |
| MIT | 55 | C |
| BSD-3-Clause | 31 | C |
| BSD-2-Clause | 4 | C |
| CC0-1.0 (`github.com/zeebo/blake3`) | 1 | C |
| GPL / LGPL / AGPL / MPL / unclassified / missing | 0 | — |

**Obligation:** Apache-2.0 §4(d) requires redistributing the NOTICE files of these modules with any binary distribution: `coreos/go-oidc/v3`, `prometheus/client_golang`, `prometheus/client_model`, `prometheus/common`, `prometheus/procfs`, `go.yaml.in/yaml/v3`, `google.golang.org/grpc`, `gopkg.in/yaml.v3` (`poc-binary-notice-files-2026-12-14.csv`). MIT and BSD require keeping copyright and licence texts. The product build must generate a bundled `THIRD_PARTY_LICENSES` file automatically (TECHNICAL_DEBT TD-06).

## 3. Other components in use

| Component | Version | Licence (verified how) | Commercial use / redistribution | Category | Decision |
|---|---|---|---|---|---|
| OWASP CRS | 4.25.2 | Apache-2.0 (LICENSE in the release tarball, sha256 `a2d4b2a5…`) | Allowed; keep licence and notices | C | Keep |
| Coraza | 3.8.1 | Apache-2.0 (module LICENSE) | Allowed | C | Keep |
| coraza-caddy | 2.6.2 | Apache-2.0 (module LICENSE, in the 164) | Allowed | C | Keep |
| Caddy | 2.11.9 | Apache-2.0 (module LICENSE, in the 164) | Allowed | C | Keep |
| coraza-wasilibs (profiling only) | 0.3.0 | Apache-2.0 (module LICENSE) | Allowed | C | Under evaluation |
| wasilibs/go-re2, go-aho-corasick, go-libinjection (profiling only) | 1.6.0 / 0.6.0 / 0.5.0 | MIT for the Go wrappers (module LICENSE) | Allowed for the wrapper code | C (wrappers) | — |
| …WASM-embedded code inside those modules: RE2, cre2, libc++/libc++abi, compiler-rt, Rust aho-corasick, libinjection (C) | embedded | Upstream licences are generally BSD-3 (RE2, cre2, libinjection), Apache-2.0 with LLVM exception (libc++, compiler-rt), MIT/Unlicense (Rust aho-corasick). **The modules ship only some of these notices** (go-re2 has NOTICE.txt and cre2 NOTICE.txt; no notices found for the others) | Probably allowed, but the attribution set is incomplete | **B** | Do not ship until every embedded notice is confirmed and bundled |
| tetratelabs/wazero (profiling only) | 1.12.0 | Apache-2.0 (module LICENSE) | Allowed | C | — |
| corazawaf/libinjection-go | 0.3.3 | BSD-3-Clause (module LICENSE) | Allowed | C | Keep |
| Go toolchain image `golang:1.27.5-bookworm` | build only | Go BSD-3; Debian packages mixed | Build tool, not shipped | C (build) | Pin by digest |
| `gcr.io/distroless/static-debian12:nonroot` | runtime base | Debian packages (mixed free licences) | Shipped as the image base; needs its package notices | B (notices not yet collected) | Generate SBOM with Syft before distribution |
| grafana/k6 | 2.4.0 | AGPL-3.0 (per inventory, not re-read) | Test tool only, not modified or distributed | C as a tool | Never bundle in the product |
| go-ftw, albedo | — | Not re-read | Test tools only | B until read | Read before Phase 1 CI |
| curlimages/curl | 8.11.1 | curl licence (MIT-style), not re-read | Test tool only | B until read | — |

**No category A component was found in the repository.**

### 3.1 Components added by the JSON performance work (2026-12-14)

| Component | Version | Licence (verified how) | Category | Decision |
|---|---|---|---|---|
| `wasilibs/go-re2` (Go wrapper; cgo mode with `-tags re2_cgo`) | 1.6.0 | MIT (module LICENSE); `internal/cre2` BSD-style (module NOTICE.txt) | C | **Adopted** for the candidate engine. In cgo mode its WebAssembly blob is not compiled in |
| Debian `libre2-9` (RE2 shared library) | 20220601+dfsg-1+b1 (bookworm) | BSD-3-Clause, Google (Debian copyright file, read in the build container). Debian's `+dfsg` repack removes an upstream file under CC BY-NC 2.5; the binary package does not contain it | C | **Adopted**. Ship `/usr/share/doc/libre2-9/copyright` with the image |
| `gcr.io/distroless/cc-debian12` (adds glibc, libstdc++, libgcc) | tag, to be pinned by digest | glibc LGPL-2.1+, libstdc++/libgcc GPL-3.0 with GCC Runtime Library Exception (Debian copyright files; the exception allows linking proprietary programs) | C, with notice obligations | Adopted as runtime base for the cgo build; collect copyright files with Syft |
| `corazawaf/coraza-wasilibs` | 0.3.0 | Apache-2.0 | C | **Not adopted**: importing it links wazero, go-aho-corasick and go-libinjection with embedded WASM (category B notices). Its `rx.go` was ported instead (`rxengine/re2.go`, attribution in THIRD_PARTY_NOTICES) |
| `owasp/modsecurity-crs:4.25-nginx-202612090212-lts` (comparison only) | digest `sha256:eecd726a…` | libmodsecurity Apache-2.0, nginx BSD-2-Clause, CRS Apache-2.0 (per upstream projects; licence files in the image not read) | B until read | Test tool only, not shipped |

## 4. Planned components — verified 2026-12-14 (P0-07)

Software: all 46 inventory components verified at upstream (`docs/evidence/phase-0/licenses/upstream-software-licenses-2026-12-14.csv`); all are permissive, except Grafana and MISP (AGPL-3.0), Wazuh (GPL-2.0), k6 (AGPL-3.0) and WebGoat (GPL-2.0+), which stay separate unmodified services, integration targets or test tools. Data sources: `docs/evidence/phase-0/licenses/data-sources-2026-12-14.md`. **Category A found: abuse.ch URLhaus/ThreatFox (paid for commercial use) and the public OSM tile servers (distribution forbidden): both excluded.** The table below is the original planning list, kept for reference.

### 4.1 Original planning list

These are in `docs/phase0/08-dependency-license-inventory.md` but were **not** verified in this pass:

| Area | Candidates | What must be checked at the source |
|---|---|---|
| Control plane | PostgreSQL, Valkey, chi, pgx, golang-migrate | Licence file at the pinned version (expected permissive) |
| UI | React, TypeScript, Vite, map library (Leaflet BSD-2 / MapLibre GL JS BSD-3 expected) | Licence file at the pinned version; every npm transitive dependency via the lockfile |
| Map data and tiles | OpenStreetMap data (ODbL), public OSM tile servers, self-hosted tiles | ODbL attribution and share-alike for derived databases; OSMF tile usage policy (public tiles are **not** an unlimited service for a product); a self-hosted tile option |
| IP geolocation / ASN | DB-IP Lite, IPinfo Lite, MaxMind GeoLite2, RIR delegation files, RIPEstat / RDAP | Redistribution inside a commercial product, attribution, update terms, account requirements. GeoLite2 is **excluded** until its EULA is confirmed to allow this use without payment |
| Threat intelligence | abuse.ch (URLhaus, ThreatFox, Feodo), Spamhaus DROP, FireHOL lists, Tor exit list, MISP feeds | Commercial use, redistribution of indicators to customers, API key requirements, rate limits |
| ML | scikit-learn, numpy, pandas; any local model weights | Library licences; model weights each carry their own licence |
| Observability | Prometheus (Apache-2.0), Grafana (AGPL-3.0) | Grafana stays optional and unmodified, or is replaced |

## 5. Rules for new dependencies (unchanged, CLAUDE.md rule 5)

Allowed without review: Apache-2.0, MIT, BSD-2/3, ISC, PostgreSQL, PSF, CC0, MPL-2.0 (unmodified). Review: LGPL, GPL, AGPL, data licences, anything "source-available". Forbidden as a mandatory dependency: SSPL, BUSL, Elastic License, paid subscriptions.

## 6. Licence for the project's own code — proposal (owner decision)

The repository is public with **no licence**: by default all rights are reserved and nobody else may use the code.

| Option | Effect | Compatibility with the dependencies found |
|---|---|---|
| **Apache-2.0 (recommended if the code is to be open)** | Permissive, explicit patent grant and patent-retaliation clause, NOTICE mechanism. Third parties may also use, modify and sell the code | Compatible with every licence found (Apache, MIT, BSD, CC0) |
| MIT | Permissive and shorter, no patent grant | Compatible |
| Proprietary licence for our own code (the repository would have to be made private, or kept public but "all rights reserved") | Teledata keeps exclusive commercial rights; the dependencies' licences still allow distribution | Compatible: all dependencies found are permissive. Their notices must still be shipped |
| AGPL-3.0 / GPL | Forces derivatives and SaaS offerings to publish source | Compatible, but limits commercial models; not recommended |

An open licence lets anyone, competitors included, sell the code. That is a business decision for the project owner, not a technical one. **Nothing is applied until the owner chooses.**
