# ADR-0020 — Platform security: second factors, shared login throttle, header policies, database TLS, management host

**Status:** Accepted · 2026-12-22 (Phase 10, stage 6). Extends ADR-0010 (dashboard) and ADR-0015 (nodes).

## Context

| Limitation | Situation |
|---|---|
| L-028 | TOTP is the only second factor. A user who loses a password or authenticator is re-created by an administrator. |
| L-029 | The per-address login limiter is in memory in each API process. |
| L-048 | The WAF adds no security headers to origin responses; doc 05 planned per-site header policies. |
| L-025 | PostgreSQL connections on the `ctrl` network are not encrypted. The superuser can connect over that network. |
| L-020 | The signing key lives on the host that also runs the first data-plane node. A host with only the control plane is impossible: pull-mode nodes keep their events in their local spool (L-051). |

## Decisions

### 1. Second factors and recovery (L-028)

- **WebAuthn security keys and passkeys** are a second factor next to TOTP, through `github.com/go-webauthn/webauthn` (BSD-3-Clause; dependencies MIT, BSD-3-Clause, Apache-2.0).
- **Ceremonies.** They run in the session that verified the password, as TOTP does. The challenge is stored on that session row. A successful assertion marks the session MFA-passed and replaces its token, as a TOTP code does.
- **Enrolment.** A user may enrol a key as the first factor instead of TOTP, and add or remove keys later. The last factor cannot be removed.
- **Failures.** They count towards the same lockout as passwords and TOTP codes.
- **RP ID and origins.** `WEBAUTHN_RP_ID` (default `localhost`, which browsers treat as a secure context, matching the SSH-tunnel access of L-027) and `WEBAUTHN_ORIGINS`.
- **Administrator recovery.** An administrator can reset a user (`POST /api/users/{id}/reset`, `users:manage`):
  - it issues a new temporary password (must be changed at the next sign-in);
  - and/or it clears every second factor (TOTP secret and keys), so the user enrols again;
  - every session of that user ends, and the action is audited.

  An administrator cannot reset their own account this way.

### 2. Login throttle in the database (L-029)

- Attempts are counted per client address in one-minute buckets in `login_throttle` (not tenant data: no `org_id`), with an atomic upsert. The limit is unchanged: 30 attempts in 5 minutes.
- Every API instance shares the counts.
- Old buckets are deleted on the way.
- Sessions were already in PostgreSQL.

### 3. Per-site response header policies (L-048)

A site may carry `response_headers`.

- **`set`.** A map from an allow-listed security header to its value:
  - `Strict-Transport-Security`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`;
  - `Content-Security-Policy` and `Content-Security-Policy-Report-Only`;
  - `Permissions-Policy`;
  - `Cross-Origin-Resource-Policy`, `Cross-Origin-Opener-Policy`, `Cross-Origin-Embedder-Policy`.

  Each has its own value check. Values never contain `{`, `}`, backticks, quotes or control characters, so nothing can be read as a Caddy placeholder or break out of the Caddyfile.
- **`override`.** `false` (default) sets a header only when the origin did not; `true` replaces the origin's value.
- **`remove`.** Only from an allow-list of fingerprinting headers: `Server`, `X-Powered-By`, `X-AspNet-Version`, `X-AspNetMvc-Version`, `X-Generator`. A policy can never strip the origin's own security headers or cookies.
- **Rendering.** A deferred Caddy `header` block in the site, applied to every response, the WAF's own included.
- **HSTS** only on sites served over HTTPS.

### 4. PostgreSQL over TLS only (L-025)

- **Certificates.** `install.sh` creates a private CA and a server certificate for `postgres` (`secrets/pg_ca.crt`, `pg_server.crt`, `pg_server.key`).
- **Server.** PostgreSQL runs with `ssl=on`, TLS 1.3 minimum, and an `hba` file:
  - local socket for the superuser and maintenance (`pg_dump` and `psql` through `docker compose exec`);
  - `hostssl` with SCRAM for the service roles;
  - `hostnossl … reject`;
  - the superuser refused on the network.
- **Clients.** Every service connects with `sslmode=verify-full` and the CA file.
- **Superuser.** It still bypasses row security by PostgreSQL's design. It is reachable only inside the database container.

### 5. Management host without a data plane (L-020)

- **Event upload.**
  - A pull-mode node's agent uploads completed spool files (`*.ndjson`, events and usage records) to `POST /api/node/events` with its node token, then deletes them locally.
  - The API checks the size bound and that every line is a JSON object, and writes the file atomically into its spool, where the ingestor stores it as before.
  - Storage is idempotent (event ID), so a retry after a crash duplicates nothing.
- **Control plane alone.**
  - **`deploy/control-only.yaml`.** An overlay that leaves out `waf-proxy` and `waf-agent`.
  - **`LOCAL_AGENT=false`.** The API only builds the signed archives that nodes pull; nothing is staged for a local agent.

  The bundle signing key is then on a host that serves no traffic.
- **Trust in nodes.** A node token can now also submit events. Nodes are already trusted to enforce the configuration; a forged event can feed candidates (human approval) and the response engine (bounded, ADR-0014). Disabling the node stops both at once.

## Alternatives rejected

- **A signing service on the same host.** It separates processes, not hosts. The risk of L-020 is a compromise of the host that serves traffic.
- **Self-service password reset by e-mail.** It needs an SMTP service and a mail-based recovery path, a new external dependency and attack surface. Administrator reset covers recovery. Mail stays possible later.
- **Valkey for the login throttle.** It is a new service for a counter that PostgreSQL already serves to every instance.
- **Free-form response headers.** One mistake could weaken the origin's own policy or break the Caddyfile.

## Consequences

- **Migration 000011:**
  - `login_throttle`;
  - `webauthn_credentials` (RLS);
  - `sessions.webauthn_challenge`.
- **New secrets:** `pg_ca.crt`, `pg_server.crt`, `pg_server.key`. Upgrades create them once (runbook).
- **New dependency:** `go-webauthn/webauthn` and its tree, recorded in the dependency inventory.
- **Lab:** a test switches the lab to the control-only layout, serves traffic from node 2 alone, checks event upload and key placement, then restores the lab.
