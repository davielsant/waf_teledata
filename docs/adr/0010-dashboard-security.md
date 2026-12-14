# ADR-0010 — Dashboard security architecture

**Status:** Accepted · 2026-12-14 (Phase 3)

## Decision

1. **Authentication.**
   - Passwords use argon2id (m = 64 MiB, t = 3, p = 2) with a minimum of 12 characters. Unknown users cost the same work as known ones.
   - **TOTP MFA (RFC 6238) is mandatory for every account.** It is enrolled at first sign-in, and nothing beyond `me`, enrolment, verification and logout works until it is passed.
   - A code is accepted once only (`totp_last_step`). TOTP secrets are encrypted with AES-256-GCM, with the user ID bound as additional data.
   - Five failed passwords or codes lock the account for 15 minutes. Logins are also limited per client address (30 per 5 minutes per API instance).
   - Accounts created by an administrator get a server-generated temporary password that must be changed after MFA.
2. **Sessions.**
   - A 256-bit random token in an `HttpOnly`, `SameSite=Strict` cookie, `__Host-` + `Secure` when served over TLS. Only its SHA-256 is stored.
   - Timeouts: 30 minutes idle, 12 hours absolute. The token is rotated after MFA (no session fixation).
   - Every other session ends on a password change, and all of a user's sessions end when the user is disabled.
   - Sessions live in PostgreSQL in Stage 1 instead of Valkey (doc 02); one store fewer to operate.
3. **Tenant isolation.**
   - The cookie is `<org id>.<token>`. The org part only selects the RLS scope for the lookup, and the session is found by the hash of the whole value.
   - Every request runs in a transaction with `app.org_id` from the session. RLS is enabled and forced on every tenant table, and `waf_api` has no BYPASSRLS.
   - The only cross-tenant read is `node_site_configs()`, a definer function used to build node-wide bundles and check hostname uniqueness.
4. **CSRF.** Every non-GET request needs the session's CSRF token in `X-CSRF-Token` (constant-time comparison). Browser requests marked cross-site (`Sec-Fetch-Site`) or with a foreign `Origin` are refused.
5. **XSS.**
   - CSP `default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'`, with no inline code or eval.
   - The API returns JSON only (encoding/json escapes `<`, `>`, `&`) with `nosniff`.
   - The UI renders every value as text through React; `dangerouslySetInnerHTML` is forbidden and checked in CI.
6. **RBAC.** Roles are admin ⊃ operator ⊃ analyst ⊃ viewer, mapped to permissions in one table (`api/auth.go`) and checked on every route. The test suite enumerates the full role × route matrix.
7. **Audit.**
   - Every privileged action is written in the same transaction as the change to `audit_log`, hash-chained per organization (`audit` package). Actions covered: login success and failure, MFA, password change, logout, user, site, publication, verification.
   - `waf_api` may only INSERT and SELECT audit records. Verification recomputes the chain and checks the head, so altered, removed or reordered records are reported.
8. **Publication.**
   - The API holds the bundle signing key and builds bundles with the same `publish` package as the CLI.
   - The data-plane containers mount only the public key (closes L-020 at container level).
9. **Exposure.** The API is published on `MGMT_IP`, default `127.0.0.1`. Administrators reach it through an SSH tunnel or a management VPN, never from the Internet.

## Consequences

- Stage 1 trades Valkey-backed sessions for one fewer dependency. Session reads add one indexed PostgreSQL lookup per request.
- WebAuthn (doc 05) is not implemented yet; TOTP is the only second factor.
- The login rate limiter is per API instance (memory); multi-instance deployments need a shared limiter.
- Publication is node-wide. With several organizations on one node, a publication by any authorized operator ships every organization's saved site configuration (Phase 9 moves to per-organization bundles or nodes).
