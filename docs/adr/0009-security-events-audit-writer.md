# ADR-0009 — Security events through a Coraza audit-log writer plugin

**Status:** Accepted · 2026-12-14 (implements ADR-0005)

## Context

ADR-0005 requires redacted security events, written by the data plane to a local spool without ever delaying requests, and ingested into PostgreSQL by a separate service. Two problems had to be solved without forking coraza-caddy:
- Coraza's native log lines have no hostname (L-010).
- coraza-caddy logs matched rules, full URIs and matched data to Caddy's log (S-03).

## Decision

1. **Capture.** The own module `dataplane/caddy/wafevents` registers a Coraza audit-log writer (`plugins.RegisterAuditLogWriter("teledata_events")`). Each site enables it with:
   - `SecAuditEngine RelevantOnly`, with the relevant status `^(?:(5|4)(0|1)[0-9])$`;
   - `SecAuditLogParts ABFHKZ` (K carries the matched-rule data);
   - `SecAuditLog /spool/<site>`.

   Coraza calls the writer only for blocked transactions, and for transactions that would have been blocked in DetectionOnly mode. The **site name comes from the bundle**, never from the request.
2. **Redaction at the source.**
   - Request bodies, cookies and the `Authorization` header are never read.
   - Values of sensitive parameters (password, token, key, session, card, …) are masked in the URI and in matched data.
   - Control characters and invalid UTF-8 are replaced, and every field is length-capped.
3. **Spool.**
   - One process-wide spooler per directory receives events through a non-blocking channel. When the buffer is full, events are dropped and counted.
   - Files are completed by age (2 s) or size (16 MiB). When the spool reaches 512 MiB, new events are dropped and counted.
   - A panic while building an event is recovered and counted; it never reaches the request.
4. **Caddy's own WAF log is excluded** (`log default { exclude http.handlers.waf }` in every generated Caddyfile). The redacted spool is the only source of security events.
5. **Ingestion.** `controlplane/ingest` reads completed files and inserts them into the daily-partitioned `security_events` table:
   - per organization, with `app.org_id` set for RLS (forced);
   - as an insert-only role;
   - with `ON CONFLICT DO NOTHING` on `(ts, event_id)`, so delivery is at-least-once.

   A file is deleted only after commit. Database errors caused by the content (SQLSTATE classes 22/23) fall back to event-by-event inserts and quarantine the refused events; they can never stall the pipeline.

## Consequences

- The data plane never waits for the control plane: with PostgreSQL and the ingestor stopped, blocking and serving continued and the events were delivered afterwards (Phase 2 evidence).
- Only relevant transactions produce events. Request totals for dashboards need separate counters (Phase 3 / Phase 8).
- Coraza does not expose the interruption status to audit writers. The event stores the response status when known and `action=blocked`; it never invents a status.
- The Phase 2 acceptance run found a real defect this design must keep guarded against: a NUL byte in an attack payload (`%00`) made PostgreSQL refuse the event, which stalled ingestion. Both layers now sanitize, and the ingestor quarantines anything the database still refuses.
