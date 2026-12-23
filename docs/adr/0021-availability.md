# ADR-0021 — Availability: proxy start from the verified bundle, shared address between nodes, node pools

**Status:** Accepted · 2026-12-23 (Phase 10, stage 7). Extends ADR-0003 (signed bundles), ADR-0004 (fail closed) and ADR-0015 (nodes).

## Context

| Limitation | Situation |
|---|---|
| L-047 | A restarted proxy started on the fail-closed bootstrap and served nothing until `waf-agent` noticed (up to its 5 s interval) and re-applied the bundle. Several nodes could serve the same sites (Phase 9), but nothing moved traffic between them: no shared address, no health-based failover. |
| L-050 | Every node received one bundle with every organization's sites. Inspection shares (stage 1) bound one organization's concurrency, but CPU, memory and network stay physically shared, and there was no way to give a customer a node of its own: every node served everyone. |

## Decisions

### 1. The proxy starts on the last verified bundle (L-047)

- **Entry point.** The proxy image's entry point is `waf-start` (`dataplane/cmd/waf-start`, package `dataplane/boot`). It reads the agent's `state.json`, verifies the current bundle's signature and every file hash with the public key (now also mounted in the proxy, read-only), and execs Caddy on that bundle's Caddyfile.
- **Fallback.** It tries the last known-good bundle next, then falls back to the bootstrap. It never starts an unverified bundle. A missing key or state, a tampered file, a version name that is not a version, or a manifest naming another version all lead to the bootstrap (fail closed, ADR-0004).
- **Probes per start.** `waf-start` writes a boot marker (`/run/caddy/boot.json`, random id) in the directory shared with the agent. When the proxy runs the current bundle and the marker is new, the agent runs that bundle's probes once (`boot_verified`). If they fail, it falls back exactly as after a failed apply (`boot_probe_failed`). A new image therefore never serves a bundle that no longer passes its probes. Nothing is reloaded when the probes pass.
- **What it does not change.** The time Docker takes to stop and start the container is untouched (measured in the lab: about 7 s to stop and 6 s to start on the bench VM). Node failover (§2) is the answer to that.

### 2. Shared service address (L-047)

- **Image.** `waf-teledata/keepalived` (`dataplane/ha`):
  - keepalived 2.3 from Debian 13 (GPL-2.0-or-later, run as its own process, never linked);
  - plus `waf-ready`, the proxy health check with `-bundle`: healthy only while a signed bundle runs, never on the bootstrap.
- **VRRP settings.** Unicast VRRP between the listed peers only (`check_unicast_src`), one-second adverts, and both nodes start as `BACKUP` with `nopreempt`. A recovered node does not take the address back, which would cause a second interruption.
- **When a node holds the address.** Only while `waf-ready` passes (two failures release it, two successes are needed to hold it). A node that is down, that runs the bootstrap, or whose proxy does not answer therefore never holds the address.
- **Deployment.** Overlay `deploy/ha.yaml`:
  - keepalived runs with host networking and `NET_ADMIN`/`NET_RAW`/`NET_BROADCAST` only;
  - the proxy's health endpoint is published on `127.0.0.1` only;
  - `PUBLIC_IP` is the shared address;
  - the host sets `net.ipv4.ip_nonlocal_bind=1` so the backup can bind it.

  Configuration is through environment variables, validated at start (`HA_VIP`, `HA_PEERS`, `HA_PRIORITY`, `HA_ROUTER_ID`).
- **Planned maintenance.** Stopping keepalived on the holder first hands the address over at once (keepalived announces priority 0). Then the proxy restarts without a gap for clients.
- **Not provided.** Connections in flight on a failing node are lost. Both nodes must be on one layer-2 segment; across sites an external load balancer or DNS failover is still needed. Certificates must be available on both nodes (shared Caddy storage, or DNS-01 issuance): certificate synchronisation is still open (L-051).

### 3. Node pools (L-050)

- **Pools.**
  - Every node has a pool (`waf_nodes.pool`, default `shared`).
  - The platform role can place an organization on a dedicated pool (`organizations.node_pool`; `PUT /api/platform/orgs/{id}/pool`, with a reason, audited in both organizations' logs) and move a node (`PUT /api/platform/nodes/{id}/pool`).
  - An organization cannot choose its own pool.
- **Publication.**
  - Every publication builds one signed bundle per pool, all under the same version: the shared pool, every pool with an organization, and every pool with an enabled node.
  - A pool without organizations gets a bundle without sites (`sitecfg.ParsePool`). Its nodes stay healthy on a signed configuration but refuse every host. An organization that leaves a pool is therefore removed from its nodes at the next publication.
  - Archives: `archive/bundles` (shared pool, as before) and `archive/pools/<pool>/bundles`.
  - `bundle_publications.pools` records the site count per pool.
- **Node access.** A node's `sync` and bundle downloads are served from its own pool's archive only. A dedicated node never receives other organizations' configuration (the intel snapshot stays common, as before).
- **Guards.**
  - Placing an organization on a pool requires an enabled node there.
  - The last enabled node of a pool with organizations cannot leave it.
  - Disabling a node is never blocked (it is the response to a compromised node).
- **Local agent.** The host's own agent (single-host layout) is in the shared pool.
- **Migration.** 000012 adds the columns and extends `node_site_configs()` and `platform_orgs()`.

## Consequences

- A proxy restart no longer adds the agent's reaction time: the proxy listens with the bundle as soon as Caddy has loaded it.
- With two nodes and the shared address, a node failure costs about the VRRP takeover time, and planned maintenance costs almost nothing (measured: `docs/phase10/stage-7.md`).
- A customer can have its own node: its traffic, CPU and memory are separate from other organizations'. Everything else keeps the shared nodes.
- Node tokens still identify nodes only. A node moved to another pool keeps its token.
