# 09 — Initial Server Resource Requirements

Status: DRAFT — Phase 0. These are **sizing assumptions to be validated by benchmarks in Phase 2/8**. They are not measured capacity.

## 1. Assumed Stage 1 workload (confirm with the organization)

- 3–10 protected domains.
- Peak ≤ 500 req/s aggregate, average ≤ 50 req/s.
- Security events: up to ~1–5 M/day under active scanning.

## 2. Single-node reference sizing

| Profile | vCPU | RAM | Disk | Includes |
|---------|------|-----|------|----------|
| **Minimum** (lab/PoC) | 4 | 8 GB | 100 GB SSD | proxy, api, web, postgres, valkey, ingestor, intel-worker |
| **Recommended Stage 1** | 8 | 16 GB | 500 GB NVMe (separate volume for PG + spool) | + learning, prometheus, grafana |
| **With OpenSearch** | 12–16 | 32 GB | 1 TB NVMe | + opensearch (8 GB heap) |

Rough budget (recommended profile): waf-proxy 2–4 GB (CRS per site × reload headroom), PostgreSQL 4 GB (`shared_buffers` 2 GB), learning 2–4 GB at batch peak, the rest about 2 GB, and the OS plus page cache take what is left.

## 3. Network

- 2–3 NICs or VLAN sub-interfaces (public, origin, mgmt). The public NIC must be ≥ the uplink speed.
- Static public IP (through NAT), plus IPv6 if available.

## 4. OS

- Debian 12/13 or Ubuntu 24.04 LTS, minimal install, CIS Level 1 baseline, unattended security updates for the OS, NTP (chrony), auditd.
- Docker Engine and Compose v2 from the official Docker apt repository.

## 5. Backup storage

- An off-host target (NFS/SMB/S3-compatible such as MinIO **(AGPL, separate service)** or Garage (AGPL), or plain SSH/rsync) with ≥ 30 days of retention for PG dumps, config bundles, keys (encrypted) and certificates.
