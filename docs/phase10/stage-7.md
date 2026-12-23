# Phase 10 — Stage 7: availability

Stage 7 covers L-047 and L-050. Design: ADR-0021. Evidence: `docs/evidence/phase-10/stage-7/2026-12-23/`.

CI: the stage 7 commit (e0f1c86) failed in `scripts` (shellcheck misread an apostrophe in a `${VAR:?message}` of `waf-ha.sh`; every other job green, run 51366358963). After the fix (2fe71b4): green, run 51368797140.

**Status labels:** RESUELTA, PARCIALMENTE RESUELTA, MITIGADA, NO RESUELTA, EXTERNA, NO APLICABLE.

**Tests:**

| Test | Result | Evidence |
|---|---|---|
| Unit (`-race`, every Go module) | 22 packages pass in 9 modules; gofmt and vet clean | `unit-tests.txt` |
| DB integration (PostgreSQL 17, production grants) | migrations up/down/up OK (000012); 59 tests pass, including `TestNodePools` | `lab-db-test.txt` |
| Lab e2e stage 7 | **55/55** (run 3). Run 1: 48/52, run 2: 54/55 (details below) | `lab-e2e-stage7.txt`, `-r1`, `-r2` |
| Lab regression stage 6 (nodes, control-only host, PostgreSQL TLS, keys, publishing) | **38/38** on the stage 7 images | `lab-regression-stage6.txt` |
| Trivy, new image `waf-teledata/keepalived` | CRITICAL 0 (CI gate); HIGH 68, all in Debian 13 base packages (util-linux, perl, dpkg…), 65 without a fix | `trivy-keepalived.txt` |
| Restart measurements | per run and scenario | `restart-gap/*.json` |
| Dashboard | type-check and Vite build pass (API image build) | CI `web` |

## Audit of the initial state

| Item | Found in the code |
|---|---|
| Proxy start | Image entry point `caddy run --config /etc/caddy/Caddyfile` (the fail-closed bootstrap). `/config` on tmpfs (no autosave). The agent's `ensureRunning` re-applies the current bundle at its next round (5 s interval). |
| Several nodes | Pull-mode nodes (Phase 9) serve the same bundle; no shared address, no health-based failover. The health endpoint answers 200 even on the bootstrap. |
| Restart cost (re-measured before any change, `restart_gap.py`, 3 restarts) | 9.0 / 9.4 / 13.7 s without service; `docker restart` itself took 10.7–12.7 s. Caddy's shutdown takes milliseconds; Docker took about 7 s to stop and 6 s to start the container on the bench VM. |
| Organizations and nodes | `publishBundle` built one bundle with every organization's sites; `node/sync` served the same archive to every node. **A customer could not have a node of its own**: any node served everyone. |

## Per limitation

### L-047 — A proxy restart interrupts traffic; no failover between nodes

| | |
|---|---|
| Previous state | PARCIALMENTE (Phase 9: more nodes possible, the load balancer was the operator's) |
| Technical cause | The proxy started on the bootstrap and waited for the agent; nothing moved traffic between nodes |
| Solution | **Proxy start** (`waf-start`, `dataplane/boot`): starts Caddy on the newest bundle the agent applied whose signature and files still verify (current, then last good, else bootstrap); writes a boot marker; the agent runs the bundle's probes once per start (`boot_verified`, or `boot_probe_failed` and the usual fallback). **Shared address** (`dataplane/ha`, `deploy/ha.yaml`): keepalived 2.3 (Debian 13), unicast VRRP between the listed peers, `nopreempt`, a node holds the address only while `waf-ready` (health check `-bundle`) sees a signed bundle. **Agent robustness:** a stopping proxy (admin API with no configuration, or gone during a re-apply) is no longer treated as a failed bundle |
| Files | `dataplane/boot/*`, `dataplane/cmd/waf-start/main.go`, `dataplane/cmd/healthcheck/main.go`, `dataplane/agent/{agent.go,agent_test.go}`, `dataplane/cmd/waf-agent/main.go`, `dataplane/caddy/Dockerfile`, `dataplane/Dockerfile.agent`, `dataplane/ha/{Dockerfile,waf-ha.sh}`, `deploy/{ha.yaml,compose.yaml,node/compose.yaml}`, `tests/phase10/restart_gap.py` |
| Migrations | None |
| Tests | **Unit:** `TestChoose` (current verified; tampered current → last good; another key, a renamed release, a path in the state, no key → bootstrap), `TestMarker`, `TestProxyStartedOnBundle` (probes once per start, no reload; failing probes fall back), `TestProxyStoppingIsNotAFailure`. **Lab:** see the measurements below; with the agent stopped, a restarted proxy serves the bundle and still blocks; a tampered release is refused at start (bootstrap, `hash mismatch`), nothing served uninspected, a publication restores service |
| Results | Two nodes behind one address: node failure about 1–2 s without service, a node on the fail-closed bootstrap about 1–1.5 s, planned maintenance no measurable gap. No attack passed in any scenario |
| Residual risk | A **single node's restart is not faster**: the gap follows the duration of `docker restart` (see below). Nodes must share a layer-2 segment; across sites an external load balancer or DNS failover is needed. Connections in flight on a failing node are lost. Certificates must already be on every node (L-051). VRRP between the peers is unauthenticated (unicast, source-checked; the segment must be trusted). The keepalived image (Debian 13 slim) carries 68 HIGH findings in base packages it does not use at runtime, mostly without a fix: rebuild it when Debian publishes fixes |
| Final state | **PARCIALMENTE RESUELTA** |

**Measurements** (lab, `restart_gap.py`: 4 clients, a new TLS connection per request every 50 ms, every 5th request an SQL injection; "gap" = first to last unexpected result):

| Scenario | Run 1 | Run 2 | Run 3 | Attacks passed |
|---|---|---|---|---|
| Single node, `docker restart`, before this stage | 13.7 / 9.0 / 9.4 s | — | — | 0 |
| Single node, `docker restart`, with `waf-start` | 9.7 / 9.2 / 14.5 s | (in evidence) | 22.1 / 14.6 / 9.2 s | 0 |
| Two nodes: holder's proxy killed | 0.63 s | 1.17 s | 1.66 s | 0 |
| Two nodes: holder on the fail-closed bootstrap | 24.1 s (**defect**, below) | 1.04 s | 1.42 s | 0 |
| Two nodes: planned maintenance (keepalived stopped, proxy restarted) | 0 s | 0.008 s | 0 s | 0 |

**Negative result: a single node's restart is not faster.** Run 1 had a check "median gap lower than before", and it failed (before 9.4 s, after 9.7 s). The single-node gap tracks the duration of the restart command (10–24 s). The proxy logs show:

- Caddy serves the verified bundle about 0.8 s after `waf-start` runs;
- the old process exits in milliseconds;
- the rest is Docker stopping and starting the container on this VM, and that time varies.

So the agent's wait that `waf-start` removes was never a large part of the gap here. The comparison is kept as reported data, not as a criterion. The criterion is now the property `waf-start` does provide: a proxy restarted while its agent is down serves the bundle. Before this stage it stayed on the bootstrap until the agent came back.

### L-050 — Organizations share every node

| | |
|---|---|
| Previous state | PARCIALMENTE RESUELTA (stage 1: inspection share per organization) |
| Technical cause | One bundle for all nodes; no placement of organizations |
| Solution | **Node pools** (ADR-0021 §3): `waf_nodes.pool` (default `shared`), `organizations.node_pool`. The platform role places an organization (`PUT /api/platform/orgs/{id}/pool`, reason, audited in both organizations) and moves nodes (`PUT /api/platform/nodes/{id}/pool`). Each publication builds one signed bundle per pool under one version; a pool without organizations gets a bundle without sites (healthy, refuses every host). A node syncs and downloads only its pool's bundles. Guards: a pool needs an enabled node before an organization is placed there; the last node of a pool in use cannot leave it. Dashboard: Platform → Node pool column and node pool, enrol with a pool |
| Files | `db/migrations/000012_node_pools.*`, `controlplane/api/{handlers.go,platform.go,server.go,pools_test.go}`, `dataplane/sitecfg/sitecfg.go` (`ParsePool`), `dataplane/publish/{publish.go,publish_test.go}`, `web/src/pages/Platform.tsx` |
| Migrations | 000012 (`waf_nodes.pool`, `organizations.node_pool`, `bundle_publications.pools`, `node_site_configs()`, `platform_orgs()`) |
| Tests | **Unit:** `TestEmptyPoolBundle` (signed, no sites, no probes, refuses every host; refused without `AllowEmpty`). **DB** `TestNodePools`: only the platform places organizations (403), not on a pool without nodes (409), invalid pools and reasons (400), a path-like pool name refused; after placement the shared bundle lacks B's site and the dedicated node's archive has only B's site; sync per pool; last node cannot leave (409); back on shared, the dedicated node's bundle is empty; audited in both organizations. **Lab:** a new customer on a dedicated pool is served by node 2 only (200, attack 403), not by the shared node; the provider's site is not on node 2; back on shared, node 2 is healthy on its signed empty bundle and serves nothing |
| Results | A customer can have its own node(s): separate CPU, memory and network |
| Residual risk | Organizations on the shared pool still share nodes (bounded by their share). The intel snapshot is common to every node (as before; entries are scoped per organization). A dedicated node keeps serving its last bundle if it stops syncing; disabling it stops its token, not its proxy |
| Final state | **RESUELTA** |

## Defects and findings during the stage

| Finding | Found by | Outcome |
|---|---|---|
| keepalived **silently disabled the readiness check** when it could not switch to `nobody` (`cap_drop: ALL`), so a node on the fail-closed bootstrap kept the shared address (24 s without service until its agent returned). It affected `deploy/ha.yaml` as written | Stage 7 lab run 1 | `SETUID`/`SETGID` added; `waf-ha` refuses to start when it cannot drop to `nobody`; the e2e checks the log for a disabled check |
| A stopping proxy answers its admin API with no configuration: the agent re-applied, failed (socket gone), fell back and **forgot its current bundle**. Traffic was unaffected (`waf-start` used the last good bundle), but boot verification stopped until the next publication. The race already existed before this stage | Stage 7 lab run 2 | Empty configuration or a proxy gone during a re-apply or start probes means "try again next round"; `TestProxyStoppingIsNotAFailure` |
| Per-pool staging directory not created | `TestNodePools` (first DB run) | Created before the build |
| Test: the tampering container ran as another user and could not write the release (nothing was tampered with) | Stage 7 lab run 1 | Tampering as the bundle owner, with a setup check |
| Test: org B has sites from other tests; the per-pool count was compared exactly | DB run 2 | Compared as at least one |
| Test: `TestEmptyPoolBundle` looked for `reverse_proxy` anywhere, which the global `order` line always contains | Full unit run | Looks for the directive at the start of a line |
| Version collisions on a control-only host (no local inbox or releases to check) | Code review | The version search also checks the archive |
| A transient TLS timeout from `proxy.golang.org` failed the first API image build | Build | Retried; not a product issue |

## Lab

The shared address used for the tests is `10.231.250.100`, inside the lab's own Docker bridge (`wafteledata_edge`). keepalived ran in each node's proxy network namespace. The LAN, the Proxmox network and the VMs' addresses were not touched. After the tests the keepalived containers were removed and the address was gone.
