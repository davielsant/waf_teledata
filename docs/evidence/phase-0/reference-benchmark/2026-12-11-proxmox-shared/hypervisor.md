# Run context — shared Proxmox hypervisor (NOT reference hardware)

These numbers are **indicative only**. The hypervisor does not meet the reference host requirements in
`docs/operations/reference-benchmark-host.md` §1 (dedicated, non-overcommitted cores).

- Hypervisor: Proxmox VE 9.2.2, node `pml`, Intel Xeon W-2135 (6 cores / 12 threads), 125 GiB RAM.
- Shared with other production VMs; ~57 vCPU assigned on 12 threads (overcommitted). No CPU pinning.
- WAF host VM `DAVIEL-waf-bench` (VMID 121): 4 vCPU, 8 GiB RAM, Ubuntu Server 24.04.4, Docker 29.10.2.
- Load generator VM `DAVIEL-waf-loadgen` (VMID 122): 2 vCPU, Ubuntu Server 24.04.4, k6 2.4.0 in Docker.
- Network: both VMs on the same bridge (vmbr0), DHCP addresses. Port 8080 on the WAF VM was restricted to the
  load generator with a temporary `DOCKER-USER` iptables rule.
- Run: `WAF_ADDR=172.30.36.110 WAF_SSH=daviel@172.30.36.110 VUS_LIST="1 10" DURATION=30s bash poc/coraza-caddy/bench-remote.sh`
  (k6 run as the invoking uid, fix in the same commit). 48 runs, 2026-12-11 20:18–20:43 UTC.

Proxmox node status (API `/nodes/pml/status`):

| When (UTC) | loadavg 1/5/15 | node CPU | RAM used | RAM available |
|---|---|---|---|---|
| 2026-12-11T19:08:18Z (before) | 5.33 / 7.07 / 6.97 | 45.8 % | 80.9 GiB | 44.6 GiB |
| 2026-12-11T20:44:02Z (after)  | 9.45 / 10.76 / 8.84 | 47.8 % | 79.8 GiB | 45.7 GiB |

`waf_mem` in `bench.csv` is the container-wide memory at mid-run. The container is restarted per PL, not per
row, so memory left by a previous heavy row is carried over (e.g. the 1.1–2.0 GiB on some `nowaf.test` rows).
