# Deploying WAF Teledata (Phases 1–9)

The data plane is `waf-proxy` (Caddy + Coraza + CRS 4.25.2 + own modules) and `waf-agent`. The proxy starts **fail-closed**: every host answers 503 and nothing is proxied until the agent applies a signed bundle. Configuration changes only arrive as Ed25519-signed bundles (ADR-0003). There is no admin API on TCP; it exists only as a Unix socket shared with the agent.

## 1. Requirements

- Linux host with Docker Engine and Compose v2 (`docs/operations/reference-benchmark-host.md` §2–3 shows the installation).
- One address for the WAF (`PUBLIC_IP`) configured on the host. Nothing else is published.
- Origins reachable from the host on a dedicated network. Origins outside Docker must accept traffic only from the WAF: see `deploy/nftables/origin-protect.nft.sample`.

## 2. Install

```bash
cd deploy
cp .env.example .env          # set PUBLIC_IP
bash scripts/install.sh       # preflight, build, key pair, start fail-closed
```

`install.sh` generates `secrets/bundle.key` and `secrets/bundle.pub` once. Only the public key is mounted into `waf-agent`. In production, keep `bundle.key` on the administration side and not on the WAF host. From Phase 3 the API signs bundles.

## 3. Configure sites and publish a bundle

Write a site list (format: `dataplane/sitecfg/sitecfg.go`; example: `deploy/lab/sites.json`):

```json
{
  "acme": { "email": "ops@example.org" },
  "sites": [
    { "name": "shop", "hosts": ["shop.example.org"], "origin": { "url": "http://10.20.0.5:8080" },
      "mode": "block", "tls": "acme", "paranoia_level": 1, "max_body_bytes": 1048576, "max_args": 1000, "inspect_max": 16 }
  ]
}
```

- `mode`: `block` (CRS blocking), `detect` (DetectionOnly) or `maintenance` (503, nothing proxied).
- `tls`: `acme` (Let's Encrypt by default, or `acme.ca`) or `internal`.
- Defaults: PL1, 1 MB body, 1,000 arguments, 16 concurrent inspections per site. Values are validated strictly, so unknown fields or unsafe hostnames, origins or paths are refused.

```bash
bash scripts/publish-bundle.sh sites.json ../rules/custom
docker exec wafteledata-waf-agent-1 /usr/local/bin/waf-agent status
```

The agent then:
1. verifies the signature and every file hash;
2. refuses versions that are not newer than the current one;
3. copies the bundle to `releases/` and verifies it again;
4. loads it through the admin socket;
5. runs probes: each site must answer, and a blocking site must block a SQLi probe.

On any failure it rolls back to the last good bundle, or to the fail-closed bootstrap if there is none. After a proxy restart it re-applies the current bundle within one interval (5 s).

## 3.1 False positives: allowed methods and scoped exclusions (Phase 2)

- REST APIs that use `PUT`, `PATCH` or `DELETE` declare them per site, so CRS rule 911100 does not block them:

  ```json
  "allowed_methods": ["GET", "HEAD", "POST", "OPTIONS", "PUT", "PATCH", "DELETE"]
  ```

  `TRACE` and `CONNECT` cannot be allowed.
- A CRS false positive is fixed with the narrowest exclusion that works, always with a `note`. Three forms are allowed:
  - **rule + target**, site-wide: `{"rule_id": 942100, "target": "ARGS:search", "note": "..."}`;
  - **rule + path**: `{"rule_id": 932236, "path_prefix": "/rest/products/search", "note": "..."}`;
  - **rule + target + path**.

  Whole rules cannot be removed site-wide, and the anomaly-evaluation rules (949/959), initialisation (901) and own rules cannot be excluded at all.
- Find the rule to exclude from the stored event (`rule_ids`, `detail`) before excluding anything, and keep the site in `detect` mode while tuning.

## 3.2 Security events (Phase 2)

Every blocked request, and every request that detection mode would have blocked, becomes a redacted event:
1. `waf-proxy` writes it to the `spool` volume (ADR-0009).
2. `ingestor` stores it in PostgreSQL `security_events`, partitioned by day, with RLS by organization.

Query as the superuser for administration:

```bash
docker exec -i wafteledata-postgres-1 psql -U postgres -d waf -c   "SET app.org_id='00000000-0000-0000-0000-000000000001'; SELECT ts, site_name, action, uri, rule_ids, category FROM security_events ORDER BY ts DESC LIMIT 20"
```

If PostgreSQL or the ingestor stop, the WAF keeps blocking and serving. Events wait in the spool (bounded at 512 MiB) and are delivered when the service returns. Events the database refuses are kept in `spool/quarantine/`.

## 3.3 Management dashboard (Phase 3)

The `api` service serves the dashboard and its API on `${MGMT_IP:-127.0.0.1}:8443`. It is never published on `PUBLIC_IP`. It holds the bundle signing key and publishes bundles itself, so after Phase 3 `publish-bundle.sh` is only needed for scripted installs.

Create the first administrator (prints a temporary password once):

```bash
docker compose exec api /usr/local/bin/api create-admin -email admin@example.com
```

From a workstation, open an SSH tunnel and browse to `http://127.0.0.1:18443/`:

```bash
ssh -N -L 18443:127.0.0.1:8443 admin@waf-host
```

At first sign-in the dashboard requires TOTP enrolment (any RFC 6238 authenticator app) and a new password. Roles: `admin` (users and everything else), `operator` (sites and publication), `analyst` (events and audit), `viewer` (overview and sites, read only). Audit → *Verify chain* recomputes the audit hash chain.

If the dashboard is reached other than through a tunnel, give it a certificate (`TLS_CERT_FILE`, `TLS_KEY_FILE`) and set `API_SECURE_COOKIES=true` (L-027).

Upgrading an installation from before Phase 3: create the `waf_api` role first (L-031).

## 3.4 Threat intelligence (Phase 4)

`intel-worker` downloads the enabled feeds (Spamhaus DROP v4/v6 daily, the Tor exit list hourly as a score signal). The API turns them into a signed snapshot that `waf-agent` installs; `waf_intel` refuses listed addresses before any other inspection (ADR-0011).
- **Dashboard → Threat intelligence:**
  - see what the WAF node applied;
  - look up an address;
  - add manual block or allow entries (reason and duration required);
  - enable or disable sources (admin).
- **Per site:** `"intel": "monitor"` only logs, `"intel": "off"` disables it. Detection-mode sites always log only.
- **Behind a CDN or load balancer:** configure trusted proxies first, or the reputation lookup sees the proxy's address (L-033).
- **Outbound access:** the worker is the only service on the `intel_egress` network. Allow HTTPS to `www.spamhaus.org` and `check.torproject.org` from the host.

Upgrading from Phase 3: `bash scripts/upgrade-roles.sh` (creates `waf_intel` and its secret), then `docker compose up -d --build`.

## 3.5 Behavioural protection (Phase 5)

Each site may add a behavioural policy to its configuration (Dashboard → Protected sites → Behaviour policy, JSON). It ships in the signed bundle. See ADR-0012.

```json
{
  "rate_limits": [{ "name": "api", "path_prefix": "/api", "requests": 100, "window_seconds": 60, "block_seconds": 60 }],
  "login_protection": [{ "name": "login", "path": "/login", "max_failures": 5, "window_seconds": 300, "block_seconds": 900,
                         "stuffing_failures_per_minute": 50 }],
  "bot": { "mode": "block" },
  "traffic_baseline": { "factor": 5, "min_per_minute": 600 }
}
```

- **Rate limits:**
  - `key` is `ip` (default), `session` (with `session_cookie`; the value is hashed, never stored) or `site`.
  - Refused requests get 429 with `Retry-After`.
- **Login protection:**
  - It counts responses with `failure_status` (default 401); set the status your application uses for a failed login.
  - Request bodies are never read.
- **Bot scoring:**
  - Logs by default; `"mode": "block"` refuses scores ≥ 90 (scanners, fake crawlers).
  - Verified crawlers need their range sources (Dashboard → Threat intelligence; Google/Bing ship disabled, L-034).
- **Traffic baseline:** reports spikes only.
- **Detection-mode sites** log every behavioural decision and never refuse.
- **Behind a CDN or load balancer:** set `TRUSTED_PROXIES` in `.env` (comma-separated CIDRs) and publish again. Otherwise every client shares the proxy's address and limits apply to all of them together.

## 3.6 Continuous learning (Phase 6)

The `learning` service analyses the last 7 days of security events every hour (`LEARN_INTERVAL`), or at once from Dashboard → Learning → *Run analysis now*. See ADR-0013.

It proposes two kinds of rules:
- an **exclusion**, for a CRS rule that keeps blocking ordinary input in one argument;
- a **virtual patch**, for an attack campaign that shares a word sequence.

Every candidate is linted and replayed with the same Coraza, RE2 engine, CRS release and site directives as the proxy. The page shows the replayed requests, the false-positive count against the legitimate corpus and, for exclusions, the corpus attacks that would no longer be blocked at that target.

**Nothing reaches the WAF until people approve it and the configuration is published.**
- **Settings** (admin):
  - `Approvals required` is 1 or 2 (the two-person rule).
  - `Automatic rollback after N false-positive reports` applies to deployed virtual patches.
- **Approve or reject** (admin, operator) with a reason. An approval creates a rule version; it ships with the next *Publish*.
- **Roll back** (admin, operator) retires the effective version (the previous one, if any, takes effect) and publishes at once.
- **Report false positive** (Dashboard → Security events → event) feeds the analysis and the automatic rollback.
- **Reproduce a replay** from the database:

  ```bash
  docker compose exec learning /usr/local/bin/waf-learn replay -org <org-id> -candidate <id>
  ```

  Exit 0 and `"identical": true` mean the stored metrics were reproduced.

Upgrading from Phase 5: `bash scripts/upgrade-roles.sh` (creates `waf_learning` and its secret), then `docker compose up -d --build`.

## 3.7 Advanced protection (Phase 7)

See ADR-0014.

**API schema validation.** Add `api_security` to the site's behaviour policy (Dashboard → Protected sites). The document must be OpenAPI 3.0 or 3.1 JSON.

```json
{ "api_security": { "mode": "block", "schemas": [
  { "path_prefix": "/api", "unknown_paths": "block", "spec": { "openapi": "3.0.3", "paths": { "/items": { "get": {} } } } } ] } }
```

- **What is checked.** Under `path_prefix`, undeclared paths and methods, invalid path and query parameters, and JSON bodies that do not match the schema get 400. Detection-mode sites and `"mode": "log"` only record them.
- **Test before blocking.** Start with `"mode": "log"` and watch the `api-schema` events: an incomplete document blocks real calls.
- **Unsupported keywords** are listed as warnings and not enforced (L-043).

**Challenges.** Set `"bot": { "mode": "challenge" }` (optional `challenge`: `score`, `spike_score`, `difficulty` 8-24, `ttl_minutes`).
- A page load scoring at or above `score` (default 50) gets a short proof-of-work page; during a traffic spike, `spike_score` applies (default 20).
- Scores at or above `block_score` (default 90) are refused, as in block mode.
- `/.well-known/waf-challenge` is answered by the WAF itself.

**Automatic response** (Dashboard → Automatic response):
- **Mode:** the default `monitor` records what would be blocked. Switch to `enforce` once the proposals look right.
- **What it blocks:**
  - single addresses with `attack_events` attacks in 10 minutes, or 3 brute-force lockouts in an hour;
  - a /24 (IPv4) or /48 (IPv6) once `escalate_after` of its addresses are blocked — never wider;
  - temporarily (`block_minutes`, at most 24 h), and at most `max_blocks_per_hour` blocks an hour. The rest wait for approval.
- **Never blocked:** protected ranges, `TRUSTED_PROXIES`, allowlists and built-in ranges. Add your offices, monitoring and partners to the protected ranges.
- **People:** approve or reject pending actions, revoke active ones, all with a reason. Everything is audited.

## 3.8 Organizations, nodes and usage (Phase 9)

See ADR-0015. The organization created at installation is the **provider**; the others are customers.

**Platform role.** A provider administrator grants `platform` to a provider user (Dashboard → Users). The role exists only in the provider organization (the database refuses it elsewhere). It manages organizations, nodes and global feed sources, and sees per-organization counts and usage totals — never sites, events or audit records of a customer.

**Customer onboarding** (Dashboard → Platform):
1. Create the organization (name, slug). Its users sign in with the slug as organization.
2. Add its first administrator: the temporary password is shown once; send it out of band. The administrator enrols MFA and changes the password at first sign-in, then manages users, sites, rules and intel of that organization alone.
3. **Suspension** (with a reason) ends the organization's sessions and blocks sign-in; its sites leave the nodes at the next publication. Reactivation brings them back at the next publication. The provider cannot be suspended.

**Publication per organization.** "Publish" ships the caller's saved sites and generated rules. Other organizations' sites go out as they last published them: a draft never reaches the nodes through someone else. Sites show *unpublished* until their organization publishes. Hostnames are unique across organizations.

**Intel per organization.** Manual entries and automatic blocks apply to the organization's own sites only (`waf_intel` option `org`, rendered from the bundle). Feed indicators stay global.

**Additional nodes** (`deploy/node/compose.yaml`, on another host):
1. Dashboard → Platform → Nodes → Enrol node. Copy the token (shown once) to `secrets/node_token` on the new host; copy `secrets/bundle.pub` from the first node.
2. `.env`: `PUBLIC_IP` (the node's public address), `CONTROL_URL` (the dashboard API, `https://...` outside a private network; `CONTROL_CA_FILE` for a private CA).
3. `docker compose -f compose.yaml up -d`. The node starts fail-closed, pulls the latest signed bundle and intel snapshot, verifies and applies them like the first node, and reports its versions (Nodes shows *in sync* or *behind*).
4. Certificates: share the Caddy certificate storage between nodes, or let each node answer ACME challenges (L-051). Events and usage records: the node's agent uploads its completed spool files to the API (`POST /api/node/events`, Phase 10 stage 6) and deletes them; nothing to ship by hand.
5. Put a load balancer or DNS in front of the nodes (not part of the product). Disable a node's token to stop it receiving configuration; it keeps serving its last bundle.

**Usage.** Every inspected request is counted per site and minute by the proxy and stored by the ingestor (`usage_records`, no request data). Dashboard → Usage shows requests, blocked and detected per day and site; Platform shows totals per organization (billing input, L-050).

## 3.9 Inspection performance and overload (Phase 10, ADR-0016)

**Split JSON injections** (site field `json_cross_field`, Dashboard → Protected sites → *Split JSON injections*):
- `log` (default): rule 100111 records injections split across adjacent JSON fields (SQLi, XSS). The event names the JSON paths, never the values.
- `block`: rule 100110 refuses them with 403. On a detection-mode site they are logged as would-block.
- `off`: no check.

Start with `log`, watch the events, then switch to `block`.

**JSON depth.** Every site refuses JSON nested deeper than 64 levels (400).

**Concurrent inspections.** Three bounds apply. A request that gets no slot within 1 s is refused with 503 and `Retry-After`; it is never forwarded uninspected.
- **Per site:** `inspect_max` (16 by default).
- **Per organization:** Platform → Organizations → *Share*. The platform role sets the organization's concurrent inspections on each node, across all its sites. It applies at the next publication. Leave it empty for no organization bound.
- **Per node:** 64 by default (`node_max_inspect` in the site configuration file). It bounds CPU and the memory held by inspections in progress.

**Saturation.**
- **Overview** warns when a site used 80 % or more of its limit in the last 15 minutes, and again when requests were refused.
- **Usage** shows, per day and site: refusals per bound (site / organization / node), mean wait for a slot, and peak concurrency against the limit.
- **Platform** shows refusals per organization.
- **What to do:** a site that keeps refusing needs a higher `inspect_max`, lower body or argument limits, or more CPU. An organization that crowds the others needs a share, or its own node (L-050).

**Memory of the proxy.** `WAF_PROXY_GOGC` (400) and `WAF_PROXY_GOMEMLIMIT` (1600MiB) tune the Go garbage collector for inspection. If you change `WAF_PROXY_MEM`, keep `GOMEMLIMIT` at about 80 % of it.

## 3.10 WebSockets, responses and OpenAPI (Phase 10 stage 2, ADR-0017)

**WebSocket message inspection.** Add to the site's behaviour policy:

```json
{ "websocket": { "max_message_bytes": 65536, "messages_per_second": 50, "idle_seconds": 300 } }
```

- **What the WAF does:** it proxies the site's WebSocket connections itself and inspects every client message with the site's CRS rules.
  - Block mode: an attack closes the connection with 1008.
  - Detection mode: the attack is recorded.
- **Optional:**
  - `inspect_binary`: binary messages that are UTF-8;
  - `inspect_server`: origin messages, log only.
- **Compression:** it is not negotiated, so WebSocket traffic uses more bandwidth.
- **Before enabling:** test the application. Close codes: 1009 too large, 1008 policy or rate, 1007 invalid UTF-8, 1002 protocol.

**Response inspection** (site editor → *Inspect responses*). CRS 950–956 detect SQL, Java, PHP and IIS errors and web shells in responses.
- **What is inspected:** HTML, text, JSON and XML responses, up to the limit (512 KiB by default).
- **What is not:** streams and binary content. A leak after the limit passes.
- **Cost:** latency and memory per response; enable it where leaks matter.

**OpenAPI documents** (site editor → *Import an OpenAPI document*).
- **Formats accepted:** YAML or JSON. The server converts YAML (anchors and aliases refused) and lists what the proxy will not enforce.
- **New documents** are added in log mode. Watch the `api-schema` events before switching `api_security.mode` to `block`.
- **What is validated:** path, query, header and cookie parameters; JSON, form and multipart bodies; common formats.

## 3.11 Event status and event pipeline (Phase 10 stage 3)

- **Request ID.** Every response carries `X-Request-Id`. It is the ID of the request's security event: Events → open the event to match a user's refusal page. The origin receives it as `X-Waf-Request-Id` and can log it.
- **Status.** The Events page shows the status the client received and its source: `waf` (refused by the WAF), `proxy` (the origin did not answer: check the origin) or `origin`.
- **Event pipeline.** If the ingestor or the database is down, events wait in the `spool` volume, up to `WAF_SPOOL_MAX_MB` (512 by default) and while the disk keeps 256 MiB and 5 % free. Beyond that they are dropped, counted and announced:
  - **Overview** warns at 80 % spool fill and on any dropped event.
  - **Usage** shows the drops per day and site.
  - **Platform** shows them per organization.

  Traffic is never slowed by the event pipeline.

## 3.12 Platform security (Phase 10 stage 6, ADR-0020)

- **Second factors.** Users choose an authenticator app (TOTP) or a security key / passkey at their first sign-in, and add or remove keys under My account. Keys need a secure context: the dashboard as `http://localhost:8443` through the SSH tunnel (default `WEBAUTHN_RP_ID=localhost`), or HTTPS with `WEBAUTHN_RP_ID=<host name>` and `WEBAUTHN_ORIGINS=https://<host name>[:port]`. `WEBAUTHN_RP_ID=off` disables keys.
- **Recovery.** Administrators reset another user's password and/or second factors (Users), with a reason; the user's sessions end.
- **Response headers.** A site's `response_headers` adds security headers to every response (the origin's own value wins unless `override` is true) and removes fingerprinting headers (`Server`, `X-Powered-By`, `X-AspNet-Version`, `X-AspNetMvc-Version`, `X-Generator`). Sites → "Use recommended headers" fills a starting policy: HSTS one year, `nosniff`, `SAMEORIGIN`, `strict-origin-when-cross-origin`, CORP `same-site`.
- **Database.** PostgreSQL accepts TLS 1.3 only on the network (`scripts/pg-tls.sh` creates the private CA and certificate); services verify it (`verify-full`). The superuser is refused on the network.
- **Management host without traffic** (`deploy/control-only.yaml`). Run the control plane alone so the bundle signing key is on a host that serves no traffic:
  1. On the management host: `docker compose -f compose.yaml -f control-only.yaml up -d` (no `waf-proxy`, no `waf-agent`; publications are only archived for the nodes). Serve the API over HTTPS on an address the nodes reach (`TLS_CERT_FILE`, `TLS_KEY_FILE`, `API_SECURE_COOKIES=true`, `MGMT_IP`).
  2. Every data-plane node runs `deploy/node/compose.yaml` (pull mode, above). Nodes upload their events, so the management host's ingestor stores everything.
  3. Bundle status per node: Platform → Nodes (the Overview's local bundle status shows the last local node, if any).

## 3.13 Availability (Phase 10 stage 7, ADR-0021)

- **Proxy start.** The proxy starts on the newest bundle the agent applied whose signature and files still verify (`waf-start`; it reads `secrets/bundle.pub`, mounted read-only), else on the fail-closed bootstrap. The agent then runs that bundle's probes once for the start (history: `boot_verified`, or `boot_probe_failed` and a fallback). A proxy restarted while its agent is down therefore serves the bundle instead of refusing everything.
- **Shared address** (`deploy/ha.yaml`, two or more nodes on one layer-2 segment):
  1. On every host: `sysctl -w net.ipv4.ip_nonlocal_bind=1` and persist it (`/etc/sysctl.d/90-waf-ha.conf`).
  2. In each node's `.env`: `PUBLIC_IP=<shared address>`, `HA_VIP=<shared address>/<prefix>`, `HA_PEERS=<other nodes' own addresses>`, `HA_PRIORITY` (e.g. 110 on the first node, 100 on the others), the same `HA_ROUTER_ID` everywhere (unique on the segment).
  3. Allow VRRP (IP protocol 112) between the nodes' own addresses in the host firewall.
  4. `docker compose -f compose.yaml -f ha.yaml up -d` on the first node, `docker compose -f compose.yaml -f ../ha.yaml up -d` in `node/` on the others.

  The node holding the address is the one whose proxy runs a signed bundle; `docker compose logs keepalived` shows the transitions. Both nodes need the sites' certificates (shared Caddy storage or DNS-01, L-051).
- **Node pools.** Platform → Nodes: enrol a node with a pool name (or move one: click its pool). Platform → Organizations → Node pool: place a customer on that pool (only a pool with an enabled node), then publish. The customer's sites then reach only that pool's nodes; point its DNS at them. Every pool's bundle shares the publication's version; Platform → Nodes shows each node against its own pool's latest bundle.

## 4. Backup and restore

```bash
bash scripts/backup.sh                           # backups/waf-backup-<UTC>.tar.gz (+ .sha256), mode 0600
bash scripts/restore.sh backups/waf-backup-<UTC>.tar.gz
```

The backup holds the bundles (releases and state), Caddy data (certificates and ACME account), a PostgreSQL dump, `secrets/` (signing key pair, database passwords) and `.env`. It restores a lost host from the archive alone: drill and measured RTO/RPO in `docs/evidence/phase-8/`; schedule and procedure in `runbook.md`. Because it **contains the signing key**, store it encrypted and off-host. A restore verifies the checksums before touching anything.

## 5. Lab

`deploy/lab/compose.lab.yaml` adds two origins, Pebble (ACME test CA) and its DNS. `bash scripts/install.sh --lab`, then `bash scripts/publish-bundle.sh lab/sites.json ../rules/custom lab/pebble-minica.pem` (copy `/test/certs/pebble.minica.pem` from the Pebble container first). Acceptance tests: `tests/phase1/e2e-client.sh` (from another machine) and `tests/phase1/e2e-host.sh` (in `deploy/`).

Pebble generates a new root CA every time it starts. Certificates restored from a backup were signed by the previous Pebble root, so delete `caddy/certificates/pebble*` in the `caddy_data` volume to re-issue them in the lab. With a real ACME CA this does not apply.
