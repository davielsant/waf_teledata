# Reference benchmark host — setup and run guide

Status: Phase 0. Purpose: produce the latency and capacity numbers that ADR-0002 criterion 6, P0-09, risk R17 and L-015 are waiting for. The dev-machine numbers in `poc/coraza-caddy/RESULTS.md` §4 are not valid for sizing: Docker Desktop on Windows, 4 shared vCPU, with the load generator on the same CPUs.

This is a **lab** setup. It is not the production install, and it is not hardened beyond what the measurement needs. Never expose it to the Internet.

## 1. Topology

```
 ┌──────────────────────┐   isolated lab LAN (same switch,   ┌──────────────────────┐
 │ Load generator       │   ≥ 1 Gbit/s, no Internet ingress) │ WAF host (reference) │
 │ Ubuntu Server 24.04  │ ─────────────────────────────────► │ Ubuntu Server 24.04  │
 │ Docker + k6 (image)  │   TCP 8080 to WAF_ADDR only        │ Docker + PoC image   │
 │ runs bench-remote.sh │ ── SSH (key) ────────────────────► │ WAF_ADDR:8080 only   │
 └──────────────────────┘                                    └──────────────────────┘
```

Two separate machines. The load generator must never share CPUs with the WAF host. That was the main defect of the dev-machine baseline.

| | WAF host (reference) | Load generator |
|--|--|--|
| Role | Sized like the planned Stage 1 node (doc 09 §2, "Recommended") | Must not be the bottleneck |
| CPU | 8 vCPU, **dedicated** (physical machine, or a VM with reserved/pinned cores, no overcommit) | ≥ 4 vCPU |
| RAM | 16 GB | ≥ 4 GB |
| Disk | SSD/NVMe, ≥ 50 GB free | any, ≥ 20 GB free |
| OS | Ubuntu Server 24.04 LTS, **no desktop** | Ubuntu Server 24.04 LTS (any Linux with Docker works) |

Why no desktop: a graphical session uses CPU and memory in the background, adds noise to the measurement and adds attack surface. The production node will not have one. Everything below runs over SSH.

If the WAF host is a VM, record the hypervisor, the CPU model of the physical host and whether cores are pinned. Numbers from a VM with overcommitted CPUs are not reference numbers.

## 2. Install Ubuntu Server 24.04 LTS (both machines)

1. Installer: "Ubuntu Server (minimized)" is fine. Enable **OpenSSH server**. Do not select any snaps (no Docker snap: it differs from Docker Engine).
2. Static IP on the lab LAN. Note the WAF host IP: this is `WAF_ADDR`.
3. After first boot:

```bash
sudo apt update && sudo apt full-upgrade -y
sudo apt install -y git python3 ca-certificates curl chrony
sudo timedatectl set-timezone UTC
```

4. Host firewall (WAF host): allow SSH from the admin/load-generator addresses only. Note that **ports published by Docker bypass ufw rules**. Port 8080 is protected by binding it to `WAF_ADDR` on the isolated lab LAN, not by ufw.

```bash
sudo ufw allow from <LOADGEN_IP> to any port 22 proto tcp
sudo ufw allow from <ADMIN_IP> to any port 22 proto tcp
sudo ufw enable
```

## 3. Install Docker Engine from Docker's official apt repository (both machines)

Follow https://docs.docker.com/engine/install/ubuntu/ ("Install using the apt repository"). Summary of those steps:

```bash
sudo install -m 0755 -d /etc/apt/keyrings
sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
sudo chmod a+r /etc/apt/keyrings/docker.asc
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo "$VERSION_CODENAME") stable" \
  | sudo tee /etc/apt/sources.list.d/docker.list > /dev/null
sudo apt update
sudo apt install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
sudo usermod -aG docker "$USER"   # log out and back in
docker run --rm hello-world
```

Membership of the `docker` group is equivalent to root on that host. That is acceptable on a dedicated lab machine only.

## 4. Prepare the WAF host

```bash
git clone https://github.com/davielsant/waf_teledata.git
cd waf_teledata
# Build the PoC image with the pinned versions, and re-run the functional validation on Linux.
# RELOADS=100 keeps the soak short; the 1,000-reload soak was already done (P0-05).
CADDY_VERSION=v2.11.9 CORAZA_CADDY_VERSION=v2.6.2 XCADDY_VERSION=v0.4.7 RELOADS=100 bash poc/coraza-caddy/test.sh
# Optional: CRS regression on Linux (expects 0 failures)
bash poc/coraza-caddy/ftw/run.sh
```

`test.sh` builds the image `waf-poc-coraza-caddy` that the benchmark uses. Its results go to `poc/coraza-caddy/out/`.

Before measuring, check that the host is quiet:

```bash
cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor   # "performance" preferred; record what it is
systemctl list-units --type=service --state=running        # nothing heavy besides docker/ssh
docker ps                                                   # no other containers
```

If the governor is `powersave` or `schedutil` and the machine allows it, set `performance` for the run (`sudo apt install -y linux-tools-common` then `sudo cpupower frequency-set -g performance`) and record that in the evidence. Do not apply other kernel tuning: the numbers must reflect a standard install.

## 5. Prepare the load generator

```bash
git clone https://github.com/davielsant/waf_teledata.git
cd waf_teledata
ssh-keygen -t ed25519 -N "" -f ~/.ssh/id_ed25519      # if there is no key yet
ssh-copy-id <user>@<WAF_ADDR>
ssh -o BatchMode=yes <user>@<WAF_ADDR> docker ps        # must work without a password prompt
docker pull grafana/k6:2.4.0 && docker pull curlimages/curl:8.11.1
```

## 6. Run the benchmark (from the load generator)

```bash
WAF_ADDR=<WAF_ADDR> WAF_SSH=<user>@<WAF_ADDR> bash poc/coraza-caddy/bench-remote.sh
```

What it does, for PL1 and PL4:

1. Restarts the PoC container on the WAF host over SSH, publishing port 8080 on `WAF_ADDR` only.
2. Sends benign traffic with k6 over the LAN to three sites: `nowaf.test` (proxy only, the baseline), `detect.test` (DetectionOnly) and `block.test` (blocking).
3. Traffic shapes: GET with 3 query parameters, and JSON POST with three body shapes (`BODIES`, default `10:0 300:0 10:16000`):
   - 514 bytes, 34 fields
   - ~12.6 KB, 904 fields
   - ~16.5 KB, 34 fields with one long text value
4. Concurrency steps `VUS_LIST` (default `10 50 100 200`), `DURATION` per step (default `60s`).
5. Samples the WAF container CPU and memory at mid-run.

The default matrix is 2 PL × (1 GET + 3 POST shapes) × 3 sites × 4 steps × 60 s ≈ **96 minutes**. For a first quick pass: `VUS_LIST="1 10" DURATION=30s` (≈ 25 min).

Add `VUS_LIST="1 ..."` when you need the uncontended latency (the overhead criterion). Higher steps show the saturation point (capacity).

Output: `poc/coraza-caddy/out/remote-<timestamp>/`:
- `environment.txt`: both machines' CPU, RAM, kernel, OS, governor, Docker version, image ID, k6 version
- `bench.csv`: one row per run, with columns `pl, host, mode, body_shape, body_bytes, vus, rps, avg/p50/p95/p99/max ms, ok_rate, waf_cpu_pct, waf_mem`
- one k6 summary JSON per run

Self-test without a second machine (checks the script only, not valid numbers): `WAF_ADDR=127.0.0.1 VUS_LIST=1 DURATION=10s bash poc/coraza-caddy/bench-remote.sh`.

## 7. Reading the results

- **Overhead** (ADR-0002 criterion 6: p95 overhead < 10 ms at PL1 for requests ≤ 16 KB): compare `block.test` with `nowaf.test` for the same mode, body shape and VU step, at a low VU step where the host is not saturated.
- **Capacity**: the VU step where `rps` stops growing and p95 rises sharply. Report it per body shape. Do not extrapolate beyond what was measured.
- `ok_rate` below 1.0 on `block.test` means benign requests were blocked (false positives, expected at PL4 for the JSON POST) or rejected by limits. It is not an error in the run.
- `waf_cpu_pct` is `docker stats` output: 100% = one core.

## 8. Recording evidence

1. Copy the run folder to `docs/evidence/phase-0/reference-benchmark/<date>/`.
2. Add a "Reference hardware" section to `poc/coraza-caddy/RESULTS.md` with the tables and the environment.
3. Update P0-09 in `docs/phase0/12-phase0-acceptance-criteria.md`, R17, L-015, and the ADR-0002 status.
4. If criterion 6 is still not met, the next steps are CPU profiling of Coraza on the JSON path (which rules dominate) and running the same harness against NGINX + ModSecurity v3 (ADR-0002 option 3) before the decision.
