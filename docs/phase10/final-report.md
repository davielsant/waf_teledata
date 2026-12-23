# Phase 10 — Final report: category A limitations

Owner request of 2026-12-16: resolve the category A limitations in seven stages, in the order the owner set, then report. All seven stages are done (2026-12-16 → 2026-12-23). The detail and evidence of each stage are in `docs/phase10/stage-N.md` and `docs/evidence/phase-10/`. This report summarises them in the sixteen points requested.

**Status labels:** RESUELTA, PARCIALMENTE RESUELTA, MITIGADA, NO RESUELTA, EXTERNA, NO APLICABLE.

## 1. Initial state

- **Roadmap.** Phases 0–9 complete (tags `phase-0-complete` … `phase-9-complete`, CI green).
- **Product.**
  - Caddy + Coraza + CRS data plane with signed bundles;
  - Go control plane (API, ingestor, intel worker), learning engine and React dashboard;
  - PostgreSQL;
  - multi-tenant (provider organization, platform role, pull-mode nodes).
- **Known limitations.** `docs/KNOWN_LIMITATIONS.md` listed the limitations of Phases 0–9. The owner marked category A for this phase.
- **Initial state per limitation.** Each stage document opens with an "Audit of the initial state" taken from the code before any change, and every limitation's row starts with its "Previous state".

## 2. Limitations confirmed

Every limitation in the request was confirmed in the code before it was changed. None was found already solved.

Two findings went further than the limitation text:

- **L-050:** every node served every organization. The Phase 9 advice "a large customer belongs on its own node" could not actually be followed.
- **L-047:** a node's health endpoint answered 200 even on the fail-closed bootstrap.

| Stage | Limitations |
|---|---|
| 1 Performance and overload | L-006, L-015, L-017, L-018, L-050 (share part) |
| 2 Inspection coverage | L-004, L-014, L-043 |
| 3 Events and observability | L-023, L-024 |
| 4 Behaviour state, login, challenges | L-035, L-036, L-044 |
| 5 Continuous learning | L-038, L-040, L-041, L-042 |
| 6 Platform security | L-028, L-029, L-020, L-025, L-048 (and the event half of L-051) |
| 7 Availability | L-047, L-050 |

**Order.** The owner's order was kept. One documented dependency was handled inside stage 6: L-020 needed L-051's event upload.

## 3. Functionality that already existed

These were found in place during the audits, and were reused rather than rebuilt:

- **Inspection:** the `inspect_limit` admission per site; WebSocket handshake inspection; OpenAPI validation of paths, query parameters and JSON bodies.
- **Events:** the `waf_events` spool and ingestor (ADR-0009).
- **State:** per-proxy behaviour state, and the challenge mode of `waf_bot`.
- **Learning:** the candidate → approval → `rule_versions` workflow (ADR-0013).
- **Dashboard:** TOTP MFA, sessions in PostgreSQL, and the per-account lockout.
- **Nodes and rollout:** pull-mode nodes (ADR-0015); the agent's probes, rollback and fail-closed bootstrap (ADR-0003/0004).

## 4. Changes made

| Stage | Main changes |
|---|---|
| 1 | Coraza 3.8.2. Sound literal prefilter in the RE2 operator (shared across rules and sites after the soak). GC tuning. Cross-field JSON rules 100110/100111. JSON depth limit. Site, organization and node inspection bounds with metering and alerts |
| 2 | `waf_websocket` (frame inspection with the site's CRS). Per-site response inspection (CRS 950–956, gzip). Wider OpenAPI coverage and YAML import |
| 3 | `waf_events_tx`: effective status, source, X-Request-Id. Per-site drop counting, spool bound and disk guard, queue and spool metering with alerts |
| 4 | Behaviour state shared between nodes through the agent and the API (2 s), restored after restart. Login failure by redirect or text, per-account locks. Stuffing answered with challenges. Shared challenge key with rotation |
| 5 | Shadow stage and promotion of generated rules. Virtual patches before CRS. Exclusion watch with automatic retirement. Per-organization and per-site thresholds. Multi-rule false positives after an operator report |
| 6 | WebAuthn keys and passkeys; administrator reset. Login throttle in PostgreSQL. Per-site response header policies. PostgreSQL TLS 1.3 only with `verify-full`, superuser refused on the network. Control-only management host with node event upload |
| 7 | `waf-start` (the proxy starts on the last verified bundle; probes once per start). keepalived shared address (`deploy/ha.yaml`). Node pools per organization. Agent robust to a stopping proxy |

## 5. Files modified

The full lists are in each limitation's "Files" row of the stage documents. By area:

- **Data plane:**
  - `dataplane/caddy/{rxengine,inspectlimit,wafevents,wafbehavior,wafintel}`;
  - `dataplane/{sitecfg,publish,rulelint,behavior,apischema,agent,boot,bundle}`;
  - `dataplane/cmd/{waf-start,waf-agent,healthcheck,lab-origin}`;
  - `dataplane/ha`; the Dockerfiles.
- **Control plane:**
  - `controlplane/api` (handlers, platform, auth, webauthn, learning, shadow, nodeevents, state, server);
  - `controlplane/ingest`, `controlplane/cmd/api`.
- **Learning:** `learning/{analyze,engine}`.
- **Dashboard:** `web/src` (Usage, Overview, Platform, Sites, Learning, Login, Account, Users; `webauthn.ts`, `api.ts`).
- **Deployment:** `deploy/{compose.yaml,node/compose.yaml,control-only.yaml,ha.yaml,multinode.yaml,postgres/pg_hba.conf,scripts/pg-tls.sh,scripts/install.sh}`, lab overlays.
- **Tests:**
  - `tests/phase10/{e2e_stage1..7.py,restart_gap.py,soak,softkey}`;
  - `tests/phase2/db-test.sh`, `tests/phase6/e2e.py`;
  - unit tests next to the code.
- **Docs:** ADR-0016 … ADR-0021; `docs/phase10/`; `KNOWN_LIMITATIONS.md`; runbook; deployment guide; dependency inventory; `PROJECT_STATUS.md`; `CLAUDE.md`.

## 6. Architecture changes

| ADR | Decision |
|---|---|
| 0016 | Inspection performance (prefilter, GC) and admission bounds per site, organization and node |
| 0017 | WebSocket message inspection, response inspection, wider OpenAPI |
| 0018 | Behaviour state shared through `waf-agent` and the API: no per-request call (ADR-0001), no new service (Valkey not adopted) |
| 0019 | Shadow stage and promotion; virtual patches before CRS; exclusion watch |
| 0020 | WebAuthn, login throttle in PostgreSQL, header policies, PostgreSQL TLS, control-only host and node event upload |
| 0021 | Proxy start from the verified bundle, keepalived shared address, node pools |

**Unchanged principles:**

- the data plane still makes no synchronous call to the control plane while serving (ADR-0001);
- inspection fails closed (ADR-0004);
- generated rules still need human approval (ADR-0007; promotion is a second human step).

## 7. Database changes

| Migration | Content |
|---|---|
| 000008 `inspection_load` | Usage load columns, organization share (`max_inspections`), platform functions |
| 000009 `event_pipeline` | Event status and source, drop, queue and spool figures |
| 000010 `learning_shadow` | `rule_versions.mode`, `enforced_at`, `promoted_by`; per-site thresholds; exclusion watch setting |
| 000011 `platform_security` | `login_throttle`, `webauthn_credentials` (RLS forced), `sessions.webauthn_challenge` |
| 000012 `node_pools` | `waf_nodes.pool`, `organizations.node_pool`, `bundle_publications.pools`, `node_site_configs()` and `platform_orgs()` extended |

Every migration was tested up, down and up again on PostgreSQL 17 with the production grants. Every tenant-owned new table has RLS enabled and forced.

## 8. Tests run and results

| Stage | Lab e2e | DB integration | Regressions | CI |
|---|---|---|---|---|
| 1 | 22/22 | 48 | Phase 9 46/46, Phase 7 51/51, go-ftw 4,987/4,987 | green (50086457505) |
| 2 | 34/34 | 49 | stage 1 22/22, Phase 9 46/46, Phase 7 51/51, go-ftw 4,987/4,987 | green (50095963709) |
| 3 | pass | 50 | stages 1–2, Phase 9, Phase 7, go-ftw | green after a dependency fix (50308271213) |
| Soak | 4 h + 1 h with reloads, no leak | — | — | green (50920002110) |
| 4 | 36/36 (two nodes) | — | every Go module `-race` | green (51140040093) |
| 5 | 38/38 | 55 | Phase 6 39/39 | green (51162720605) |
| 6 | 38/38 (run 2; run 1 35/38) | 58 | stage 5 38/38 | green (51184579625) |
| 7 | 55/55 (run 3; run 1 48/52, run 2 54/55) | 59 | stage 6 38/38; every Go module `-race` (22 packages) | red on shellcheck (51366358963), green after the fix (51368797140) |

Failed runs are kept in the evidence with their causes. Each was either a product defect, fixed (listed in each stage's "Defects" table), or a test defect, fixed and explained.

## 9. Benchmarks before and after

Every figure below was measured in the lab (bench VM: 4 CPUs, 8 GB). The method and raw data are in the evidence.

| Measurement | Before | After | Where |
|---|---|---|---|
| 904-field JSON body, p95 added latency | 324 ms | 116 ms (target 50 ms **not met**) | stage 1 |
| Same, 4-CPU throughput | 11 req/s | 37 req/s | stage 1 |
| Prefilter soundness | — | 143,117 inputs, no missed match; go-ftw 4,987/4,987 | stage 1 |
| Proxy live heap (soak) | 136 MB | 76 MB | soak |
| Proxy container memory under load | 850–960 MiB | 529–599 MiB | soak |
| Saturated site (2 slots, 64 clients) | unbounded | 104 × 200, 152 × 503 with Retry-After; mean wait 323 ms | stage 1 |
| Single proxy restart, time without service | 9.0 / 9.4 / 13.7 s | 9.2–22.1 s (**not improved**: Docker's stop and start dominate) | stage 7 |
| Two nodes, holder fails | no failover | 0.6–1.7 s | stage 7 |
| Two nodes, holder on the fail-closed bootstrap | no failover | 1.0–1.4 s | stage 7 |
| Two nodes, planned maintenance | no failover | 0–0.008 s | stage 7 |

## 10. Security regression tests

Each stage re-ran the security checks of the earlier phases it could affect:

- **Cross-tenant negative suite** (Phase 9, DB, every run).
- **Attacks refused in every lab e2e.** Every stage 7 restart and failover scenario counted attacks answered without a 403: 0 in every run.
- **go-ftw CRS conformance** (stages 1–2).
- **Fail-closed checks:**
  - CI "proxy starts fail-closed";
  - tampered bundle and tampered release never loaded (agent and `waf-start`);
  - empty pool bundle refuses every host.
- **Negative authentication and authorization tests:**
  - forged assertion, key added with the password alone, self-reset, organization placing itself on a pool;
  - superuser and plain-text connections refused by PostgreSQL.
- **Audit hash chain** verified at the end of each lab e2e.
- **Supply chain:** Trivy CRITICAL gate on every image (new image `keepalived`: CRITICAL 0) and govulncheck in CI.

## 11. Limitations fully resolved (RESUELTA)

- **L-014** (response inspection, within the stated limits)
- **L-023** (status of blocking events)
- **L-025** (PostgreSQL TLS; superuser off the network)
- **L-029** (login throttle shared)
- **L-042** (virtual patch before CRS)
- **L-048** (security headers on origin responses)
- **L-050** (organizations sharing every node)

## 12. Limitations partly resolved

| Status | Limitation | Remaining part |
|---|---|---|
| PARCIALMENTE RESUELTA | L-006, L-015 | 904-field p95 116 ms, target 50 ms not met; cost inside Coraza's rule loop |
| PARCIALMENTE RESUELTA | L-017 | Adjacent JSON values, SQLi and XSS only |
| PARCIALMENTE RESUELTA | L-004 | No compression; non-UTF-8 binary messages; origin messages recorded only |
| PARCIALMENTE RESUELTA | L-043 | Keywords and formats outside the list are warnings |
| PARCIALMENTE RESUELTA | L-035 | Sharing approximate (2 s); needs the control plane |
| PARCIALMENTE RESUELTA | L-036 | Slow stuffing below the threshold; non-browser API clients blocked during stuffing |
| PARCIALMENTE RESUELTA | L-044 | Challenges need JavaScript; clearance per address and User-Agent |
| PARCIALMENTE RESUELTA | L-038 | Shadow figures only from events; shadow length is a human decision |
| PARCIALMENTE RESUELTA | L-040 | Multi-rule needs an operator report; at most three rules on one target |
| PARCIALMENTE RESUELTA | L-028 | No self-service reset (needs e-mail); keys bound to the RP ID; no FIDO metadata check |
| PARCIALMENTE RESUELTA | L-020 | Physical separation is the operator's choice; a node token can submit events |
| PARCIALMENTE RESUELTA | L-047 | Single-node restart not faster; layer-2 only; in-flight connections lost; certificates (L-051) |
| PARCIALMENTE RESUELTA | L-051 (not in the request) | Event upload done; certificate sharing open |
| MITIGADA | L-018 | A distributed flood still causes 503 (fail closed) |
| MITIGADA | L-024 | Events dropped when a flood outlasts the spool (traffic first, ADR-0005) |
| MITIGADA | L-041 | An attack matched only by the excluded rule, from an unflagged source, stays unseen |

No limitation in the request ended NO RESUELTA or NO APLICABLE.

## 13. Limitations that depend on third parties (EXTERNA)

No limitation in the request was given the EXTERNA status. Its remaining parts depend on components outside the product's control:

- **Coraza's rule loop and CRS** (L-006/L-015, L-017). Further gains need upstream changes or fewer rules per site.
- **Docker's container stop and start time** (single-node part of L-047).
- **A load balancer, DNS failover or a layer-2 segment** for multi-site failover (L-047).
- **The FIDO metadata service** for attestation checks (L-028; deliberately not contacted).
- **An e-mail service** for self-service password reset (L-028; would be a new external dependency, CLAUDE.md rule 5).

## 14. Residual risks

The full risks are in each limitation's "Residual risk" row. The most important:

1. **Overload.** Large JSON bodies still cost about 116 ms p95, and a distributed flood answers 503 to legitimate clients (fail closed by design).
2. **Approximate sharing.** Behaviour limits between nodes can be exceeded within one 2 s exchange period. Without the control plane, nodes enforce separately.
3. **Learning.**
   - A shadowed exclusion is judged only by the requests CRS refuses.
   - An attacker can trigger the retirement of an exclusion (an availability effect, not a bypass).
4. **Availability.**
   - A single node restart costs 9–22 s on the lab VM.
   - Failover needs a shared layer-2 segment and certificates on every node.
   - VRRP between the peers is unauthenticated: the segment must be trusted.
5. **Supply chain.** The keepalived image carries 68 HIGH findings in Debian 13 base packages, most without a fix; rebuild it when fixes ship.
6. **Node tokens.**
   - They have no expiry and can submit events.
   - Disabling a node stops its token, not its proxy.
7. **Superuser.** The PostgreSQL superuser bypasses RLS by design. It is reachable only inside the database container.

## 15. Pending tasks

- **Certificate sharing between nodes** (rest of L-051). It is needed for failover with HTTP-01/TLS-ALPN certificates.
- **Push alerts** (e-mail or webhook) for load, drops and failover. Today alerts are shown on the dashboard only.
- **Further JSON inspection cost reduction** toward the 50 ms target (L-006/L-015).
- **L-053:** every publication rebuilds every site's WAF (found in the soak). Not in this request.
- **Self-service password reset**, if the owner accepts an e-mail dependency.
- **Lab hosting.** A real two-host test of `deploy/ha.yaml` on the LAN. The lab test ran inside a Docker bridge so the Proxmox network was not modified; it needs the owner's authorization and a free address.
- **Rebuild of the keepalived image** when Debian publishes fixes for its HIGH findings.

## 16. Deployment and validation instructions

1. **Back up** (`docs/operations/runbook.md` §2) and read `KNOWN_LIMITATIONS.md`.
2. **Upgrade the roles and certificates:**
   - `bash scripts/upgrade-roles.sh`;
   - `bash scripts/pg-tls.sh` (once; PostgreSQL TLS, stage 6);
   - make sure `secrets/challenge_key` exists (stage 4).
3. **Build and start:**
   - `docker compose build && docker compose up -d`; `migrate` applies 000008–000012;
   - pull-mode nodes: `docker compose -f node/compose.yaml up -d` with the new images; `secrets/bundle.pub` is now also mounted in the proxy.
4. **Publish once** from the dashboard so every pool's bundle is rendered by the new version.
5. **Validate:**
   - **Health:** `docker compose ps` all healthy; `docker compose logs waf-proxy | grep waf-start` shows "starting on the last verified bundle".
   - **Bundle status:** the history shows `boot_verified` after the next proxy restart.
   - **Database:** `SELECT version, dirty FROM schema_migrations` returns `12|f`. Every service connection uses TLS 1.3 (`pg_stat_ssl`).
   - **Lab acceptance:**
     - `python3 ../tests/phase10/e2e_stage7.py` (and earlier stages as regressions) from `deploy/` on a lab installation;
     - `bash tests/phase2/db-test.sh` for the database suite.
6. **Optional components:**
   - **Shared address:** `deploy/ha.yaml`, steps in `docs/operations/deploy-data-plane.md` §3.13: `ip_nonlocal_bind`, `HA_*` variables, VRRP allowed between the nodes.
   - **Control-only host:** `deploy/control-only.yaml` (§3.12).
   - **Node pools:** Platform → Nodes and Organizations.
7. **Rollback:**
   - start the previous images (`WAF_*_IMAGE`), or restore the backup if a migration must be undone (each has a tested `down`);
   - with `ha.yaml`, stop keepalived first.
