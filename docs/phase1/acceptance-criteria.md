# Phase 1 — Installable reverse proxy: acceptance criteria

Scope (roadmap `docs/phase0/11-roadmap.md`):
- xcaddy image, compose, bootstrap fail-closed config;
- multi-domain routing, ACME (staging CA in the lab), health checks;
- mgmt isolation;
- `waf-agent` bundle apply/rollback (static bundle).

Also in scope: installation, backup and restore (spec, doc 10 §6).

**Result (2026-12-14): all 15 criteria checked. Phase 1 complete — tag `phase-1-complete`.**

Evidence: `docs/evidence/phase-1/2026-12-14/` (lab: two Ubuntu 24.04 VMs on Proxmox, client = load generator VM, WAF = bench VM).

| ID | Criterion | Evidence | Status |
|----|-----------|----------|--------|
| P1-01 | Proxy image built reproducibly (pinned Caddy/coraza-caddy/xcaddy, CRS by checksum, base images by digest, adopted RE2 engine and modules) | `dataplane/caddy/Dockerfile`, `proxy-versions.txt` | ☑ |
| P1-02 | Docker Compose deployment with hardening (read-only, no capabilities, no-new-privileges, non-root, resource limits, log rotation) | `deploy/compose.yaml`, `compose-ps.txt` | ☑ |
| P1-03 | Starts fail-closed: without a bundle every host answers 503 and nothing is proxied | Lab run before the first bundle: HTTP 503, no TLS listener. CI job `images` asserts 503 | ☑ |
| P1-04 | **2+ test domains reach their origins** | `e2e-client.txt`: shop.lab.test → origin-a, blog.lab.test → origin-b, over verified TLS | ☑ |
| P1-05 | ACME with a staging CA in the lab | Pebble v2.10.3 issued both certificates; the client verifies the chain against the ACME root (`e2e-client.txt`, issuer "Pebble Intermediate CA") | ☑ |
| P1-06 | **Origins are unreachable except from the WAF (scan evidence)** | `e2e-client.txt`: origin addresses time out from the client. `e2e-host.txt`: internal origin network, no published ports, unreachable from an edge-network container. For origins outside Docker: `deploy/nftables/origin-protect.nft.sample` (not testable without production origins) | ☑ (lab) |
| P1-07 | **Admin ports absent from the public interface (nmap)** | `nmap-from-client.txt`: full TCP scan → only 22, 80, 443; 2019/8081/8080/14000/15000 closed. Admin API is a Unix socket (`e2e-host.txt`) | ☑ |
| P1-08 | Signed bundles: signature and hashes verified; tampered bundles refused; downgrades refused | Unit tests `dataplane/bundle`, `dataplane/agent` (`-race`); `e2e-host.txt` (hash mismatch, "not newer than current") | ☑ |
| P1-09 | **Rollback demo** | `e2e-host.txt`: a bundle with a non-existent origin fails its probes → rejected, previous bundle restored, traffic kept flowing | ☑ |
| P1-10 | Inspection proven after every apply (a blocking site must block a SQLi probe) | Probes in every bundle (`bundle-sample.txt` manifest); agent tests | ☑ |
| P1-11 | Health checks for proxy and agent | Compose health status `healthy` (`compose-ps.txt`, `e2e-host.txt`) | ☑ |
| P1-12 | Recovery after a proxy restart | `e2e-host.txt`: current bundle re-applied in 3 s | ☑ |
| P1-13 | Install, backup and restore | `deploy/scripts/*`; `e2e-host.txt`: backup → volumes destroyed → restore → same version serving | ☑ |
| P1-14 | Per-site configuration generated and validated (mode, PL, TLS, limits; injection refused) | `dataplane/sitecfg` tests (15 invalid inputs refused) | ☑ |
| P1-15 | CI: unit tests with race detector, format/vet, image builds, shellcheck | `.github/workflows/ci.yml`: GitHub Actions run 49355218368 on commit `60580d2`: all jobs passed (first run failed on an invalid container name in the CI script, fixed) | ☑ |

## Defects found during the acceptance runs (fixed)

| Defect | Found by | Fix |
|---|---|---|
| Lab firewall rule on port 80/443 also dropped containers' outbound traffic to the Internet | image build failed (apt) | Rules match the original destination address too (`--ctorigdst`) |
| Compose override paths resolve relative to the project directory | Pebble mounted a directory instead of its config | `./lab/...` paths |
| `restore.sh` created volumes without Compose labels, so `down -v` no longer removed them | `e2e-host.sh` "volumes destroyed" check | Volumes are created through `docker compose up --no-start` |
| Host test read state with tools missing from distroless images | first `e2e-host.sh` run | Read volumes through a throwaway container |
