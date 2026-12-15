# Phase 4 — Threat intelligence: acceptance criteria

Roadmap scope (doc 11): database, connectors (Spamhaus DROP, Tor, crawler ranges; abuse.ch subject to terms), scoring, expiry, snapshot into the bundle. Required evidence: feed outage test (enforcement unaffected), corroboration rule test, expiry test.

Evidence: `docs/evidence/phase-4/2026-12-15/`. Design: ADR-0011.

| ID | Criterion | Evidence | Status |
|----|-----------|----------|--------|
| P4-01 | **Corroboration rule:** a source below reliability 0.90 never blocks alone; two sources, or one source ≥ 0.90, block; allow entries and protected ranges always win | `controlplane/intel` `TestCorroborationRule`; API `TestIntelSnapshotCorroborationExpiryAndAudit`; lab e2e (0.5 + 0.5 → 403, single 0.5 → 200, allowlisted → 200) | ☑ |
| P4-02 | **Feed outage:** a failed or empty fetch keeps the indicators until they expire; enforcement continues with the feeds, database, API and worker all stopped | `TestWorkerOutageRemovalAndPrivileges`; lab e2e (outage section) | ☑ |
| P4-03 | **Expiry:** every entry expires; the data plane ignores expired entries on its own, also with the control plane down; entries removed from a feed expire on the next successful fetch | `dataplane/intel` `TestLookupPrecedenceAndExpiry`; `wafintel` `TestReloadKeepsLastGoodAndExpiryIsLocal`; API test (1-minute manual block); lab e2e (2-minute manual block lifted with the control plane stopped) | ☑ |
| P4-04 | Signed intel channel: bad signature, tampered file, wrong bundle type and downgrade rejected; the last good snapshot stays in force; corrupt snapshot files are ignored by the proxy | `agent` `TestIntelChannel`; `wafintel` reload test | ☑ |
| P4-05 | No synchronous control-plane calls on the request path: `waf_intel` reads a local file only (ADR-0001) | Code review (`wafintel.go`), outage test | ☑ |
| P4-06 | Real feeds fetched by the installation within their terms (Spamhaus DROP at most once a day; Tor as score only); abuse.ch excluded; crawler ranges disabled until reviewed | `e2e.txt` (real feed counts); migration 000003; inventory §3.4 | ☑ |
| P4-07 | Feed URLs are https and public only (SSRF, T-ADM-4), checked when stored, at connect time and on redirects | `TestFetcherRefusesNonPublicDestinations`; API test (metadata, private, loopback, http refused) | ☑ |
| P4-08 | Least privilege: `intel-worker` (role `waf_intel`) cannot read tenant data or change source settings; it is the only service with Internet egress and has no key or bundles | Worker test (permission denied); lab e2e (networks, mounts) | ☑ |
| P4-09 | Dashboard: status, address lookup, manual block/allow with mandatory reason and limits, source enable/disable (admin), Spamhaus attribution; RBAC matrix covers every intel route; every change audited | `TestRBACMatrix`; API test; lab e2e (audit); screenshot | ☑ |
| P4-10 | Intel decisions visible as redacted security events (category `reputation-ip`), detection-mode sites log instead of blocking | `wafintel` tests; lab e2e (events) | ☑ |
| P4-11 | Upgrade from Phase 3 on the same volumes (new role, migration) | Lab upgrade log (`upgrade.txt`) | ☑ |
| P4-12 | CI covers the new module and images | CI run 49547397320 green (12/12 jobs, incl. `go (dataplane/caddy/wafintel)`, `db` and the images) on commit ad2b1f8 | ☑ |

## Defects found while building and testing Phase 4 (fixed)

| Defect | Found by | Fix |
|---|---|---|
| A PostgreSQL regular expression with `{1,2000}` (above the 255 repetition limit) failed migration 000003 | DB integration test | Length check plus a simple pattern |
| A removal at the same second as a publication was ignored (truncated clock) | API test | Filtering uses the exact time; only the version is truncated |
| `$1 - interval` parameters typed as interval | DB integration test | Explicit `::timestamptz` |
| Snapshot versions could go backwards if the clock was behind the last snapshot; the agent would refuse them | Test review | New versions are based on the last version when the clock is behind |
| `go vet`: the handler copied a mutex by value | `go vet` | Signal cache behind a pointer |
| `/api/auth/me` listed a hardcoded permission set, so the UI hid the intel page | UI walkthrough | Permissions derived from the RBAC matrix; `TestRBACMatrix` checks `/me` |
| e2e checked traffic before the snapshot holding the lab feeds was applied (test race) | first e2e run (30/33) | Test publishes and waits for that version; rerun 33/33 |
