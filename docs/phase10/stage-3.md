# Phase 10 — Stage 3: events and observability

CI: the stage 3 commit (2bdde4c) failed `vulncheck`. Making wafevents depend on Caddy brought in the minimum versions of OpenTelemetry and klauspost/compress, which carry GO-2026-6974 and GO-2026-6865. After raising them to the fixed versions (eeebf85), CI is green: run 50308271213.

Stage 3 covers L-023 and L-024. Evidence: `docs/evidence/phase-10/stage-3/2026-12-17/`.

**Status labels:** RESUELTA, PARCIALMENTE RESUELTA, MITIGADA, NO RESUELTA, EXTERNA, NO APLICABLE.

## Audit of the initial state

| Item | Found in the code |
|---|---|
| Status of events | `wafevents.FromAuditLog` sets the status only when Coraza recorded a response. An interrupted request never has one: the audit log exposes `IsInterrupted()` but not the interruption status. |
| Request ID | coraza-caddy generates a random transaction ID. It accepts one from a configurable request header (`tx_id_req_header`). On interruption it returns `HandlerError{StatusCode}` with the real status. |
| Event drops | `Spooler.Enqueue` drops when the 10,000-line queue is full; the writer drops when the spool holds 512 MiB. Both are counted globally and logged as a warning once a minute. Nothing reached the database or the dashboard, nothing was attributed to a site, and nothing protected the disk beyond the 512 MiB bound. |
| Duplicates, restart | Spool files survive restarts; the ingestor stores events idempotently (`ON CONFLICT DO NOTHING` on the event ID). Already correct. |

## Per limitation

### L-023 — Status code of blocking events

| | |
|---|---|
| Previous state | Blocked events had no status |
| Technical cause | Coraza's audit log has no interruption status |
| Solution | **Handler:** `waf_events_tx` (wafevents), just before `coraza_waf`. It gives each request its own ID, discarding one sent by the client; Coraza uses it as the transaction ID (`tx_id_req_header X-Waf-Request-Id`). **Holding:** the audit writer holds the transaction's events. When the request is over, the handler records the status the client received and its source: `waf` (interruption, request or response phase), `proxy` (handler error without interruption, for example 502), `origin` (the origin's response). **Correlation:** the ID returns to the client as `X-Request-Id` and reaches the origin as `X-Waf-Request-Id`. **Storage:** `security_events.status_source` (migration 000009). **Display:** in the events API and the Events page (status, source, ID). An unknown status stays empty |
| Files | `dataplane/caddy/wafevents/{txstatus.go,txstatus_test.go,spool.go,event.go}`, `dataplane/sitecfg/sitecfg.go`, `controlplane/ingest/ingest.go` (+ test), `controlplane/api/handlers.go`, `db/migrations/000009_event_pipeline.*`, `web/src/pages/Events.tsx`, `web/src/api.ts`, `dataplane/cmd/lab-origin/responses.go` (`/lab/close`) |
| Migrations | 000009 |
| Tests | **Unit:** WAF refusal 403/waf; origin 201/origin; proxy failure 502/proxy; client ID replaced; X-Request-Id set; nothing held without the handler. **DB:** waf, proxy and origin stored; an unknown source and a missing status stored as unknown. **Lab:** block-mode attack → 403, event 403/waf with the response's X-Request-Id; detection-mode attack → 200, event 200/origin; attack on a path whose origin drops the connection → 502, event 502/proxy; a client-chosen ID is never used |
| Results | Every Coraza event carries the effective status and its source |
| Residual risk | Status known only for requests that reach `waf_events_tx`, which is every inspected site |
| Final state | **RESUELTA** |

### L-024 — Event drops under floods

| | |
|---|---|
| Previous state | Dropped when the buffer or spool was full; a log warning only |
| Technical cause | No per-site counting, no metering, no disk check |
| Solution | **Counting:** drops counted per site, in the queue and when writing. **Bound:** configurable (`WAF_SPOOL_MAX_MB`, 512 by default). **Disk:** a new spool file is opened only while the file system keeps 256 MiB and 5 % free. **Reserve:** usage records keep 1 MiB beyond the bound, so a flood cannot hide its own count. **Metering:** each minute's usage record carries the site's dropped events, the queue length and the spool fill. **Alerts:** Overview at 80 % spool fill and on any drop. **Visibility:** Usage per day and site; Platform per organization (drops and fullest spool). Traffic never waits on the event pipeline (unchanged) |
| Files | `dataplane/caddy/wafevents/{spool.go,disk_unix.go,disk_other.go,wafevents_test.go}`, `dataplane/caddy/wafbehavior/usage.go`, `controlplane/ingest/ingest.go` (+ test), `controlplane/api/{handlers.go,platform.go,load_test.go}`, migration 000009, `web/src/pages/{Overview,Usage,Platform}.tsx`, `deploy/compose.yaml`, `deploy/node/compose.yaml`, `deploy/.env.example` |
| Migrations | 000009 |
| Tests | **Unit:** drops attributed per site; the queue reported; at the bound an event is dropped while a usage record still fits. **DB:** dropped, queued and spool figures stored. **Lab:** ingestor stopped and spool bound at 1 MiB; 2,500 attack requests from 16 clients were all answered by the WAF (403); the spool stayed at 1,080 KiB; 1,824 events dropped were counted for the site, reached Usage and raised the Overview alert (spool 100 %); the events that fitted were ingested once the ingestor returned |
| Results | Drops are visible per site and organization, and announced before the spool is full |
| Residual risk | Events are still dropped under a flood that outlasts the spool: this is the design (traffic first, ADR-0005). Alerts are on the dashboard only (no email or webhook). Drops are per site, not per node |
| Final state | **MITIGADA** |

## Observation: proxy memory (closed 2026-12-21)

During the stage 1 saturation test the proxy grew from 903 MiB to 1.52 GiB (limit 2 GiB; `GOMEMLIMIT` 1600 MiB) when it had already served every earlier test of the run. On a fresh proxy the same test went from 427 to 504 MiB (`proxy-memory-observations.txt`). After a restart it ran at 377–408 MiB.

**Soak test** (`tests/phase10/soak/`, evidence `docs/evidence/phase-10/soak/2026-12-21/`): mixed traffic at 30 requests/s with response-inspection and WebSocket sites, heap profiles after GC every 5–30 minutes.
- **No leak.** Live heap 121–134 MB over 4 h (432,001 requests, 12,766 WebSocket sessions, all with the expected outcome), and 128–162 MB over 1 h with 11 reloads under load.
- **Cause of the growth:** heap allowed to grow by `GOGC=400` under saturation, plus old and new WAF sets coexisting during a reload (every publication rebuilds every site's WAF, L-053).
- **Found and fixed:** the @rx prefilter (stage 1) was built per rule and per site with a fixed 6 KB table, and was the largest live item (48–56 MB). Prefilters are now memoized with the compiled patterns, and the table is built only for large literal sets. The WebSocket handler now closes its WAF on reload, releasing its share of the memoized patterns.
- **After the fix** (same traffic, 4 reloads): live heap 76–139 MB (end 76 MB, fresh 80 MB); container 529–599 MiB under load (before 850–960) and 200 MiB at rest (before 348); p95 unchanged (42.3 ms).

## Defects and findings during the stage

| Finding | Found by | Outcome |
|---|---|---|
| A test site whose origin was unreachable made the agent reject the whole bundle (its probe got 502). This is the agent's intended fail-safe behaviour; the test was wrong | Stage 3 lab run | The proxy-failure case uses `/lab/close` on a healthy origin |
| Stage 1 test counted only site-bound refusals; one refusal of the burst happened at the node bound (64) | Stage 1 e2e on stage 3 images | The test compares refusals at all bounds; the data was exact |
| Usage API lacked the drop figures shown in Overview and Platform | Stage 3 e2e | Added (`events_dropped`, `spool_pct`) |
| wafevents pulled OpenTelemetry 1.46.0 and klauspost/compress 1.20.1 (GO-2026-6974, GO-2026-6865) once it depended on Caddy | CI `vulncheck` | Raised to the fixed versions, as in the other modules |
