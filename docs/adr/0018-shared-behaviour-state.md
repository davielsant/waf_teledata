# ADR-0018 — Shared behaviour state, stronger login protection and a shared challenge key

**Status:** Accepted · 2026-12-22 (Phase 10, stage 4). Extends ADR-0001, ADR-0012, ADR-0014 and ADR-0015.

## Context

- **L-035:** rate-limit counters, login locks and credential-stuffing detection lived in each proxy's memory. A restart cleared them, and with several nodes (Phase 9) a client spread across N nodes got N times every limit.
- **L-036:** a failed login was recognised by its status only. Distributed credential stuffing, where no address reaches its own limit, raised an event but was not stopped.
- **L-044:** the challenge HMAC key was random per proxy process. A restart, or a request reaching another node, meant one more challenge.
- **ADR-0001:** the data plane never calls another service while serving a request. A shared store queried per request (Valkey, as Phase 0 suggested) would break that, and would add a service to operate.

## Decisions

### 1. State exchanged through files and the agent, not queried per request

- **Proxy.** With `WAF_STATE_DIR`, the proxy writes `local.json` every 2 s, off the request path. For every shared limiter it lists the keys with tokens consumed (not yet refilled) and the running blocks. Bounds: 2,000 keys per limiter and 50,000 in all; blocks are listed first, then the largest consumers.
- **Agent.** `waf-agent` posts `local.json` to `POST /api/node/state` with its node token every 2 s. It writes the answer to `remote.json`.
- **Control plane.** The API keeps the last report of each node **in memory**. Reports are complete, short-lived counters, so an API restart loses nothing that the next round does not rebuild; nothing is written to PostgreSQL. The answer to a node sums, per limiter and key, what the other nodes consumed (decayed at the limiter's rate since the report arrived) and takes the latest block deadline. Reports older than 30 s are left out.
- **Enforcement.** The proxy reads `remote.json` when it changes into an atomic in-memory view. A limiter subtracts the other nodes' consumption from its own tokens and honours their blocks. Remote figures decay at the limiter's refill rate. If the agent or the API is down, the view stops changing, decays, and enforcement is local again. **Nothing waits on I/O while serving.**
- **Restart.** At start the proxy reads its own `local.json` (if under 15 minutes old) and rebuilds counters and blocks before serving with them.
- **Limiter identity.** A limiter ID names the site, the rule and its parameters (`rl|site|rule|key|requests|window`), so nodes serving the same bundle share counters; changing a rule's parameters starts a new counter.
- **What is shared.** Rate limits, per-address login locks, per-account locks and credential-stuffing mode. Not shared: bot velocity, which is a scoring signal.
- **Single host.** The state volume gives restart persistence only. With additional nodes, the control plane's host joins with `deploy/multinode.yaml`: its agent is enrolled as a node in state-only mode and keeps taking bundles from the shared volume.

**Accuracy.** The combined limit is approximate. A burst within one exchange period (2 s, plus the agent's round trip) can exceed it on several nodes before they hear of each other. Limits measured in minutes, which is what login protection and most rate limits use, are enforced across nodes to within a few seconds of traffic.

### 2. Login protection (L-036)

- **Failure detection.** A response counts as a failed login when:
  - its status is in `failure_status` (as before); or
  - it is a redirect whose `Location` contains `failure_redirect`; or
  - its first 8 KiB contain `failure_body`. For such rules the client's `Accept-Encoding` is removed, so the origin answers uncompressed. The body is searched in memory and never stored or logged.
- **Per-account lock.** With `username_field` (a form or top-level JSON field) and `account_max_failures`, failures are also counted per account across all addresses, and the account is refused (429) for `block_seconds`. The account name is hashed; events show only the hash.
- **Credential stuffing answered with challenges.** The stuffing threshold is now a shared limiter, so failures on all nodes add up. With `stuffing_action: challenge` (needs bot mode `challenge`), crossing it starts a stuffing period of `stuffing_block_seconds` (default 300) on every node. During that period:
  - login attempts without a valid clearance are refused (403);
  - `waf_bot` challenges every page navigation without one.

  Browsers solve the challenge once and log in; scripts that do not run JavaScript cannot.

### 3. Challenge key (L-044)

`WAF_CHALLENGE_KEY_FILE` (`secrets/challenge_key`, created by `install.sh`) holds the HMAC key in hex. An optional second line holds the previous key, which still verifies during a rotation. Every node gets the same file, so clearances survive restarts and are valid on all nodes. A missing or invalid file refuses the configuration; without the variable the key is random per process, as before.

## Alternatives rejected

- **Valkey (or another shared store) queried per request.** It breaks ADR-0001 and couples enforcement to another service's availability and latency. It is also a new service to run.
- **Direct gossip between proxies.** It means new open ports, peer discovery and authentication on every node. The agent already has an authenticated channel to the control plane.
- **Storing reports in PostgreSQL.** Write load every 2 s per node for data that is useless after 30 s.
- **Putting the challenge key in the signed bundle.** The bundle archive is readable by every process that handles bundles; a separate secret file is managed like the other secrets.

## Consequences

- **Accuracy:** shared limits are approximate (see above).
- **Lost exchanges:** if the API is unreachable, nodes enforce separately again; this is logged by the agent.
- **Lockout abuse:**
  - per-account locks let an attacker lock a known account for `block_seconds`. This is the usual trade-off, and the setting is off by default.
  - during a stuffing period, API clients that log in without a browser are refused until it ends.
- **Changed protocol:** new files in the state volume, a new node endpoint, and the agent's optional `CONTROL_STATE_ONLY` mode.
- **Unchanged:** no new dependency and no database migration.
