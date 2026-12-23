# Phase 10 — Stage 6: platform security

Stage 6 covers L-028, L-029, L-020, L-025 and L-048. Design: ADR-0020. Evidence: `docs/evidence/phase-10/stage-6/2026-12-22/`.

CI of the stage 6 commit (b72ed19): green, run 51184579625.

**Status labels:** RESUELTA, PARCIALMENTE RESUELTA, MITIGADA, NO RESUELTA, EXTERNA, NO APLICABLE.

**Order and dependency.** L-020 (a management host without a data plane) needs events from pull-mode nodes to reach the control plane, which was L-051's event half. That half is done here; certificate sharing (the rest of L-051) is not needed for L-020.

**Tests:**

| Test | Result | Evidence |
|---|---|---|
| Unit (`-race`, every Go module, softkey included) | all pass; gofmt and vet clean; govulncheck on controlplane: no vulnerabilities | `unit-tests.txt` |
| DB integration (PostgreSQL 17, production grants) | migrations up/down/up OK (000011); 58 tests pass, including `TestSecurityKeysAndAdminReset` and `TestLoginThrottleShared` | `lab-db-test.txt` |
| Lab e2e stage 6 | **38/38** (run 2). Run 1: 35/38, one real defect (the WAF's own 403 lacked the header policy, fixed) and two test checks (fixed) | `lab-e2e-stage6.txt`, `lab-e2e-stage6-r1.txt` |
| Lab regression stage 5 (learning, with PostgreSQL on TLS) | 38/38 | `lab-regression-stage5.txt` |
| Dashboard | type-check and Vite build pass | CI `web` |

## Audit of the initial state

| Item | Found in the code |
|---|---|
| Second factor | `handleMFAEnroll` and `handleMFAVerify`: TOTP only. Recovery meant re-creating the user. |
| Login limiter | `ipLimiter` in `server.go`: a map in the API process (30 attempts per 5 minutes per address), lost on restart, separate per instance. |
| Response headers | `securityHeaders` covers the dashboard; the WAF's own refusals set theirs. Nothing applied to origin responses; doc 05's `header_policies` never implemented. |
| Database | `sslmode=disable` in every connection string; PostgreSQL's default `pg_hba` (`host all all all scram-sha-256`), superuser reachable on `ctrl`. |
| Management host | `waf-proxy`, `waf-agent` and `api` in one compose file; the API renamed every bundle into the local agent's inbox. Pull-mode nodes kept their spool locally (lab: shared volume). |

## Per limitation

### L-028 — TOTP only; no recovery

| | |
|---|---|
| Previous state | TOTP only; recovery by re-creating the account |
| Technical cause | Only TOTP implemented; no administrator action for credentials |
| Solution | **Security keys and passkeys** (`go-webauthn/webauthn` v0.18.2, BSD-3-Clause). Ceremonies run in the session that verified the password, with the challenge kept on the session row and consumed once. A key can be the first factor or be added once the session has passed MFA (never with the password alone). A failed assertion counts towards the lockout. A signature counter that goes backwards (cloned key) is refused. The last factor cannot be removed. `WEBAUTHN_RP_ID` (default `localhost`, matching the SSH tunnel), `WEBAUTHN_ORIGINS`. **Administrator reset** (`POST /api/users/{id}/reset`, `users:manage`, reason): new temporary password and/or every second factor removed; all the user's sessions end; audited; never one's own account. **Dashboard:** login offers TOTP or a key; My account lists, adds and removes keys; Users has Reset password and Reset second factors |
| Files | `controlplane/api/{webauthn.go,webauthn_test.go,auth.go,server.go}`, `controlplane/cmd/api/main.go`, `controlplane/go.mod`, `db/migrations/000011_platform_security.*`, `web/src/{webauthn.ts,api.ts,App.tsx}`, `web/src/pages/{Login,Account,Users}.tsx`, `tests/phase10/softkey/` |
| Migrations | 000011 (`webauthn_credentials` with RLS, `sessions.webauthn_challenge`) |
| Tests | **DB** (software authenticator: P-256, attestation none): a key as the first factor; sign-in with password + key; a key cannot be added with the password alone (403); an assertion without a ceremony (409), signed by another key (401), from a cloned key (401) refused; sign count stored; only factor not removable (409), second key added then first removed; someone else's key not found; a TOTP user adds a key. **Reset:** analyst 403, self 400, empty 400; reset ends the session, removes factors, forces a new password; the old password fails; the user enrols again; audited. **Lab:** the same software authenticator against the deployed API: the key enrolled as first factor, password + key signs in, password-only key enrolment refused, forged assertion refused; administrator reset |
| Results | Phishing-resistant second factor available; credentials recoverable by an administrator without re-creating accounts |
| Residual risk | No self-service password reset (it would need e-mail: an external service and a new recovery path). Keys are bound to the RP ID: moving the dashboard to another host name means enrolling again. Attestation is not verified against the FIDO metadata service (any authenticator is accepted, as for TOTP apps). A lost key without another factor needs an administrator |
| Final state | **PARCIALMENTE RESUELTA** |

### L-029 — Login limiter per API instance

| | |
|---|---|
| Previous state | In memory per process |
| Technical cause | `ipLimiter` map |
| Solution | `login_throttle` in PostgreSQL: attempts per client address and minute, atomic upsert, the last 5 minutes summed, older buckets deleted on the way. Limit unchanged (30 in 5 minutes). Sessions were already in PostgreSQL |
| Files | `controlplane/api/{server.go,auth.go,api_test.go,webauthn_test.go}`, migration 000011 |
| Migrations | 000011 (`login_throttle`) |
| Tests | **DB:** two API instances on one database: 30 attempts split between them, the 31st and 32nd refused by either, allowed again after the window. **Lab:** 20 attempts, API restarted, 10 more answered 401, the 31st refused (429); rows in `login_throttle` |
| Results | One limit for every instance; it survives restarts |
| Residual risk | Per address only (with the per-account lockout); attackers with many addresses are slowed by the account lockout, not by this limit |
| Final state | **RESUELTA** |

### L-048 — No security headers on origin responses

| | |
|---|---|
| Previous state | Origin responses passed with the origin's headers |
| Technical cause | No per-site header policy |
| Solution | Site option `response_headers` (ADR-0020 §3): `set` from an allow-list of eleven security headers, each with its own value check; `override` (default false: the origin's own value wins); `remove` from an allow-list of fingerprinting headers. Values can contain no `{ } " \` ` or control characters. Rendered as a deferred Caddy `header` block, and again in `handle_errors` so the WAF's own refusals (Coraza handler errors) carry it. Dashboard: JSON field with "Use recommended headers" |
| Files | `dataplane/sitecfg/{headers.go,sitecfg.go,sitecfg_test.go}`, `web/src/{api.ts,pages/Sites.tsx}`, `dataplane/cmd/lab-origin/responses.go` (`/lab/headers`) |
| Migrations | None (site configuration) |
| Tests | **Unit:** rendering order and prefixes; override; error path; recommended policy valid; refused: empty policy, Set-Cookie, a value outside the list, malformed HSTS, a Caddy placeholder, a value breaking out of the block, a quote, removal of CSP or Set-Cookie, a duplicate. **Lab:** HSTS, nosniff and Referrer-Policy added to the origin's response; the origin's own X-Frame-Options DENY kept; Server and X-Powered-By removed; the WAF's 403 carries HSTS; an unsafe policy refused by the API |
| Results | Sites get a consistent header baseline without touching the origin |
| Residual risk | Only the allow-listed headers; a CSP is checked for safe characters, not for meaning. Request headers are not rewritten (doc 05's `request_set` not implemented: no use found) |
| Final state | **RESUELTA** |

### L-025 — PostgreSQL without TLS; superuser on the network

| | |
|---|---|
| Previous state | `sslmode=disable`; superuser reachable from the `ctrl` network |
| Technical cause | Default server configuration and connection strings |
| Solution | `scripts/pg-tls.sh` (run by `install.sh`; once on upgrade) creates a private CA and a certificate for `postgres`. PostgreSQL runs with `ssl=on`, TLS 1.3 minimum and `postgres/pg_hba.conf`: local socket for initialisation and maintenance, `hostssl` with SCRAM for service roles, `hostnossl … reject`, superuser rejected on the network. Every service connects with `sslmode=verify-full` and the CA. The server key is copied with the ownership PostgreSQL requires before the image's entrypoint |
| Files | `deploy/{compose.yaml,postgres/pg_hba.conf,scripts/pg-tls.sh,scripts/install.sh}`, `docs/operations/{runbook.md,deploy-data-plane.md}` |
| Migrations | None |
| Tests | **Lab:** every service connection (api, ingestor, intel, learning) TLS 1.3; a connection without TLS refused ("no encryption"); the superuser refused over the network even with TLS; verify-full against the lab CA works, against another CA fails |
| Results | Database traffic encrypted and the server authenticated; the superuser only inside its container |
| Residual risk | The superuser still bypasses row security by PostgreSQL's design; it is reachable only by someone who can run commands in the database container (host administrators). The CA key stays on the host (needed to renew) |
| Final state | **RESUELTA** |

### L-020 — Signing key on the host of the first data-plane node

| | |
|---|---|
| Previous state | Single-host layout only |
| Technical cause | The API delivered bundles to a local agent; nodes in pull mode did not send their events |
| Solution | **Event upload:** a pull-mode agent posts each completed spool file (gzip) to `POST /api/node/events` with its node token. The API checks name, size (24 MiB decompressed) and that every line is a JSON object, writes it atomically into the ingestor's spool, and the agent deletes it. Storage is idempotent. **Control-only layout:** `deploy/control-only.yaml` leaves out `waf-proxy` and `waf-agent`; `CONTROL_ONLY=true` makes the API archive bundles for nodes without staging them for a local agent. The API and agent images create `/spool` owned by the service user |
| Files | `dataplane/agent/{events.go,events_test.go,pull.go,agent.go}`, `dataplane/cmd/waf-agent/main.go`, `controlplane/api/{nodeevents.go,nodeevents_test.go,handlers.go,server.go}`, `controlplane/cmd/api/main.go`, `deploy/{control-only.yaml,compose.yaml,node/compose.yaml,lab/node2-upload.lab.yaml}`, `dataplane/Dockerfile.agent`, `controlplane/Dockerfile.api` |
| Migrations | None |
| Tests | **Unit:** files uploaded gzip and deleted only when accepted; `.part` files not sent; an oversized file set aside; state-only mode does not upload; API: file written under a name the ingestor reads, bad names, non-JSON lines, arrays and decompression bombs refused, nothing left behind. **Lab:** the lab switched to the control-only layout (no local proxy or agent; nothing answers on its address); node 2 (pull mode, own spool) applied the publication and served the site; an attack refused on node 2 reached the database through the upload; node 2's spool kept no uploaded files; only the API container mounts the signing key; the lab restored |
| Results | The signing key can live on a host that serves no traffic, with full event and usage collection |
| Residual risk | Physical separation is a deployment choice: the lab ran both roles on one VM, as separate compose projects. The nodes need the API reachable over HTTPS (L-027). A node token can now also submit events (forged events would feed learning candidates, which need approval, and the bounded response engine); disabling the node stops it |
| Final state | **PARCIALMENTE RESUELTA** |

## Defects and findings during the stage

| Finding | Found by | Outcome |
|---|---|---|
| A Coraza refusal is a Caddy handler error: the site's deferred `header` block did not apply to the WAF's own 403 | Stage 6 lab run 1 | The policy is also rendered in `handle_errors` |
| With the login throttle in the database, the integration tests (all from 127.0.0.1) shared one budget across tests | Design review before running | Each test environment starts with an empty throttle, as with the per-process limiter |
| psql renders a boolean concatenated into text as `true`, and a `wait_for` returning 0 reads as "not yet" | Stage 6 lab run 1 | Test checks fixed (the data was correct) |
| A Docker volume takes ownership from the first container that mounts it: an API or agent starting before the proxy would have created a root-owned `/spool` | Design review | `/spool` created in both images, owned by the service user |
