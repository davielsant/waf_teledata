# Phase 1 evidence — 2026-12-14

Lab: WAF = `DAVIEL-waf-bench` (172.30.36.110, Ubuntu 24.04, Docker 29.10), client = `DAVIEL-waf-loadgen` (172.30.36.96). A temporary `DOCKER-USER` rule (`lab-firewall.txt`) limits 80/443/8080 on the WAF VM to the client VM, so nothing is exposed to the rest of the LAN. The deployment is the repository's `deploy/compose.yaml` plus `deploy/lab/compose.lab.yaml`, installed with `scripts/install.sh --lab` from scratch (volumes deleted first).

| File | Content |
|---|---|
| `e2e-client.txt` | `tests/phase1/e2e-client.sh` from the client: **17/17** (routing, verified ACME TLS, WAF per site, own rule, unknown host/SNI, nmap, origin reachability) |
| `e2e-host.txt` | `tests/phase1/e2e-host.sh` on the WAF host: **22/22** (health, origin isolation, admin socket, rollback, tampering, downgrade, restart, backup/restore) |
| `nmap-from-client.txt` | Full TCP scan (65,535 ports) + UDP 443/2019/8081 of the WAF address from the client |
| `compose-ps.txt` | Services, images, health and published ports |
| `bundle-sample.txt` | The rendered Caddyfile and signed manifest of the active bundle |
| `state.json` | Agent history: applied, rejected (broken, tampered, downgrade), rolled_back, reapplied |
| `proxy-versions.txt` | Go, Caddy, modules, libre2 and CRS versions inside the proxy image |
| `images.txt` | Built image IDs |
| `lab-firewall.txt` | Lab-only port restriction on the WAF VM |

Earlier runs on the same day, before fixes (details in `docs/phase1/acceptance-criteria.md`):
- first client run 17/17;
- host runs 16/22 then 21/22 (test-tooling and `restore.sh` volume-label defects);
- one client run 12/17 after the restore drill. That run failed because the drill recreated Pebble, which generates a new root CA on every start, so the restored certificates no longer chained to the current root. Re-issuing from the current Pebble fixed it. This is a lab-CA artifact.
