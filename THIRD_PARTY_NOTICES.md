# Third-Party Notices

This repository includes or adapts the following third-party files. Each keeps its original license.

| File(s) | Source | License |
|---------|--------|---------|
| `poc/coraza-caddy/coraza.conf-recommended` | [corazawaf/coraza](https://github.com/corazawaf/coraza) v3.8.1, copied unchanged except for a one-line attribution header | Apache License 2.0 |
| `poc/coraza-caddy/ftw/ftw.yml`, `ftw/tests.sh`, `ftw/Dockerfile.ftw` | [corazawaf/coraza-caddy](https://github.com/corazawaf/coraza-caddy) v2.6.2 `ftw/`, copied | Apache License 2.0 |
| `poc/coraza-caddy/ftw/Caddyfile`, `ftw/docker-compose.yml` | Adapted from corazawaf/coraza-caddy v2.6.2 `ftw/` (modified) | Apache License 2.0 |

| `poc/coraza-caddy/rxengine/re2.go` (RE2 `@rx` operator) | Ported from [corazawaf/coraza-wasilibs](https://github.com/corazawaf/coraza-wasilibs) v0.3.0 `rx.go` (Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors), modified: prefilter removed, uses go-re2 directly | Apache License 2.0 |

The OWASP Core Rule Set (Apache License 2.0) is downloaded at build time and is not stored in this repository.

The candidate image (`poc/coraza-caddy/Dockerfile.rx`, `RX_BUILD=cgo`) links the Debian `libre2-9` package (RE2, BSD-3-Clause, Google; the Debian `+dfsg` source removes an upstream file under a non-commercial licence) and runs on `gcr.io/distroless/cc-debian12`, which ships `libstdc++` (GPL-3.0 with the GCC Runtime Library Exception). Their copyright files must be shipped with any distributed image (`docs/audit/LICENSE_AUDIT.md`).

The Apache License 2.0 text is included in [LICENSES/Apache-2.0.txt](LICENSES/Apache-2.0.txt).
