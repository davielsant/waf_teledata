# Phase 10 — Stage 4: shared behaviour state, login protection, challenges

CI of the stage 4 commit (10810a2): green, run 51140040093.

Stage 4 covers L-035, L-036 and L-044. Design: ADR-0018. Evidence: `docs/evidence/phase-10/stage-4/2026-12-22/`.

**Tests:** lab e2e stage 4 **36/36** on two nodes (`lab-e2e-stage4.txt`); gofmt, vet and `go test -race` pass in every Go module (`unit-tests.txt`). Earlier runs are kept: run 3 (31/36) shows the test defect found below, run 4 (35/36) the 403-before-429 finding.

**Status labels:** RESUELTA, PARCIALMENTE RESUELTA, MITIGADA, NO RESUELTA, EXTERNA, NO APLICABLE.

## Audit of the initial state

| Item | Found in the code |
|---|---|
| Behaviour state | `wafbehavior` limiters (rate limits, login locks, bot velocity) were process-wide maps in each proxy. Nothing was written anywhere: a restart started from zero, and each node counted on its own. |
| Login failure | Counted only when the response status was in `failure_status`. An application answering 200 with an error text, or redirecting to its login page, was not protected. |
| Credential stuffing | Detected per proxy (failures across addresses per minute) and reported as an event only. Nothing was refused. |
| Challenge key | `crypto/rand` at process start. A clearance was invalid after a restart and on any other node. |
| Phase 0 plan | Valkey as a shared store. Queried per request, it would break ADR-0001 (no synchronous calls while serving). |

## Per limitation

### L-035 — Behaviour state per proxy

| | |
|---|---|
| Previous state | Counters and locks in memory per proxy; lost on restart; N nodes gave N times every limit |
| Technical cause | No state outside the process |
| Solution | **Files, not queries** (ADR-0018). The proxy writes its shared limiters to `local.json` every 2 s (bounded: 2,000 keys per limiter, 50,000 in all, blocks first). `waf-agent` posts it to `POST /api/node/state` (node token) and writes the answer to `remote.json`. The API keeps the last report of each node in memory, and answers each node with the other nodes' use (decayed at the limiter's rate since it arrived, summed per key, latest block). Reports older than 30 s are ignored. The proxy loads `remote.json` into an atomic view: limiters subtract the remote use and honour remote blocks. Nothing waits on I/O while serving. **Restart:** the proxy restores its own `local.json` if under 15 minutes old. **Control plane's host:** `deploy/multinode.yaml` enrols its agent as a node in state-only mode (`CONTROL_STATE_ONLY`). Bot velocity stays local (a scoring signal) |
| Files | `dataplane/behavior/state.go` (+ test), `dataplane/caddy/wafbehavior/{shared.go,store.go,ratelimit.go,bot.go,stage4_test.go}`, `dataplane/agent/{state.go,state_test.go,agent.go,pull.go}`, `dataplane/cmd/waf-agent/main.go`, `controlplane/api/{state.go,state_test.go,server.go}`, `deploy/{compose.yaml,node/compose.yaml,multinode.yaml,lab/node2-shared.lab.yaml}`, `dataplane/caddy/Dockerfile`, `dataplane/Dockerfile.agent` |
| Migrations | None (reports are not stored) |
| Tests | **Unit:** merge of reports (decay, sum, latest block, stale reports, own report excluded); validation bounds; a limiter honours another node's use and block; counters and blocks survive a restart, unknown keys stay free; the agent exchanges state through a fake control plane; state-only mode does not pull bundles; the API needs a node token and answers with the other nodes only. **Lab (two nodes):** 10 requests from one address, 5 on each node, served; the 11th refused on both; another address unaffected; an address locked on node 1 refused on node 2; the lock in force after node 1's proxy restarts; with the API stopped both nodes serve and keep refusing; the agent logs the failed exchange and its recovery |
| Results | One limit across nodes; locks survive restarts |
| Residual risk | **Approximate:** a burst inside one exchange period (2 s plus the round trip) can exceed a limit on several nodes before they hear of each other. **Control plane needed for sharing:** with the API down, nodes enforce separately again (logged). Bot velocity is per node |
| Final state | **PARCIALMENTE RESUELTA** |

### L-036 — Login protection by status only

| | |
|---|---|
| Previous state | Failure by status only; distributed stuffing reported, not stopped |
| Technical cause | The response body and redirect were not examined; stuffing had no action |
| Solution | **Failure detection:** `failure_redirect` (a redirect whose `Location` contains the text) and `failure_body` (text in the first 8 KiB; the client's `Accept-Encoding` is removed for such rules; the body is searched in memory, never stored or logged). **Per-account lock:** `username_field` (form or top-level JSON field) and `account_max_failures` count failures per account across addresses and nodes; the account is refused (429) for `block_seconds`. Events carry a hash of the account name, never the name. **Stuffing answered with challenges:** `stuffing_action: challenge` (needs bot mode `challenge`). The threshold is a shared limiter, so failures on every node add up. Crossing it starts a stuffing period (`stuffing_block_seconds`, default 300) on every node: login attempts without a clearance are refused (403, rule 101021) and `waf_bot` challenges every page navigation without one (verified crawlers excluded). New rules: 101012 account locked, 101013 locked-account attempt, 101021 stuffing refusal |
| Files | `dataplane/behavior/behavior.go`, `dataplane/caddy/wafbehavior/{ratelimit.go,bot.go,common.go,stage4_test.go}`, `web/src/pages/Sites.tsx`, `dataplane/cmd/lab-origin/responses.go` (`/lab/login-redirect`, `/lab/login-text`) |
| Migrations | None |
| Tests | **Unit:** failures by redirect and by text; account locked across addresses, other accounts free; stuffing period refuses logins without a clearance and challenges navigations, a clearance passes; `challenge` refused without bot mode challenge. **Lab:** failures answered 200 with an error text recognised (address locked after 3); a failed login by redirect passed to the client; one account attacked from 3 addresses on both nodes is refused on both, another account logs in from the same address; **18 failures from 18 addresses, 9 per node in one burst each, threshold 10 per minute:** node 1 alone did not cross it; node 2 crossed it after 2–3 of its own failures, using node 1's figures (decayed during the 10 s between bursts); logins without a clearance were then refused on both nodes (403) and a page load was challenged; the stuffing period survived node 2's restart; no account name, password or response text in the events |
| Results | Applications answering 200 or redirecting are protected; one attacked account is locked everywhere; distributed stuffing is stopped for clients that do not run a browser |
| Residual risk | Stuffing slower than the threshold (for example 9 per minute against 10) is not stopped; per-address and per-account limits still apply. A client running a real browser can solve the challenge (proof of work slows it down). During a stuffing period, non-browser API clients cannot log in. Per-account locks let an attacker lock a known account (off by default). The account field is a top-level form or JSON field only |
| Final state | **PARCIALMENTE RESUELTA** |

### L-044 — Challenges

| | |
|---|---|
| Previous state | HMAC key random per process |
| Technical cause | No configured key |
| Solution | `WAF_CHALLENGE_KEY_FILE` (`secrets/challenge_key`, created by `install.sh`): hex key, optional second line with the previous key for rotation. A missing or invalid file refuses the configuration. The same file on every node makes clearances valid on all nodes and after restarts. Runbook: upgrade note and rotation procedure |
| Files | `dataplane/caddy/wafbehavior/challenge.go`, `deploy/{compose.yaml,node/compose.yaml}`, `deploy/scripts/install.sh`, `docs/operations/runbook.md` |
| Migrations | None |
| Tests | **Unit:** key file loaded; a clearance signed with the previous key accepted during rotation and refused without it; short, non-hex, empty and three-key files refused. **Lab:** a challenge solved on node 1, the browser logs in through node 2 with that clearance during stuffing; the clearance is still valid after node 2's proxy restarts |
| Results | One clearance for all nodes and across restarts |
| Residual risk | Unchanged parts of L-044: challenges need JavaScript; clearance is per address and User-Agent (clients behind one NAT share it); proof of work slows automation without stopping it |
| Final state | **PARCIALMENTE RESUELTA** (the key part is resolved) |

## Defects and findings during the stage

| Finding | Found by | Outcome |
|---|---|---|
| The lab test sent each request with its own `docker run`. A burst of 9 "parallel" failures took 124 s, so the stuffing bucket (10 per minute) refilled faster than it emptied, and stuffing never triggered | Stage 4 e2e runs 2 and 3 | One client container holds all stuffing addresses; a burst is one `docker exec` (0.1 s). Secondary addresses as /24: as /32 the first reply waited seconds for ARP |
| Response headers were never parsed in the test (`text=True` turned `\r\n` into `\n`) | Stage 4 e2e run 1 | Bytes decoded explicitly |
| A per-day window was needed for the shared rate-limit check: with a short window the bucket refilled during the slow test | Stage 4 e2e run 1 | Window 86,400 s |
| During a stuffing period, a login from an address that is also locked gets 403 (stuffing) rather than 429 (lock): the stuffing check comes first. Both are refusals | Stage 4 e2e run 4 | Expected; the test checks the API-down case with the rate-limited address instead |
