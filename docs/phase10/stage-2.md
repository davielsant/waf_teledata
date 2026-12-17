# Phase 10 — Stage 2: inspection coverage (WebSockets, responses, OpenAPI)

CI on the stage 2 commit (c8a66c1): green, run 50095963709.

Stage 2 covers L-004, L-014 and L-043. Design: ADR-0017. Evidence: `docs/evidence/phase-10/stage-2/2026-12-17/`.

**Status labels:** RESUELTA, PARCIALMENTE RESUELTA, MITIGADA, NO RESUELTA, EXTERNA, NO APLICABLE.

## Audit of the initial state

| Item | Found in the code |
|---|---|
| WebSockets | Caddy `reverse_proxy` carried the connection after Coraza inspected the upgrade request. No frame handling of our own. Compression (permessage-deflate) passed through as negotiated. coraza-caddy already tracks hijacked connections. |
| Responses | `SecResponseBodyAccess Off` fixed in the site template. coraza-caddy 2.6.2 supports response buffering, limits, `ProcessPartial` and flushing. The base configuration already listed text media types and a 512 KiB limit, both unused. |
| OpenAPI | `apischema` covered path and query parameters and JSON bodies. It checked `oneOf` as `anyOf`, enforced no formats, and listed header and cookie parameters as warnings. YAML had to be converted by hand. |

## Per limitation

### L-004 — WebSocket messages

| | |
|---|---|
| Previous state | Inherent to design: handshake only |
| Technical cause | After the upgrade, Caddy's proxy copies bytes; nothing parses frames |
| Solution | **Handler:** `waf_websocket` (`wafbehavior/websocket.go`) for sites with a `websocket` policy, placed after Coraza and before the proxy. It proxies the upgrade without `Sec-WebSocket-Extensions` and parses frames in both directions (masking, reserved bits, control frames, fragment reassembly, size, UTF-8, rate, idle timeout). **Inspection:** each complete client message is evaluated as a synthetic Coraza transaction with the site's own directives (JSON processor for JSON, form field otherwise). Block mode closes with 1008; monitor records. **Options:** `inspect_binary` (UTF-8 binaries), `inspect_server` (origin messages, log only), `max_connections`. **Slots:** after the handshake the connection runs outside the request, so it holds no inspection slot. **Events:** rules 101200–101203. **Dashboard:** `websocket` key in the behaviour policy |
| Files | `dataplane/caddy/wafbehavior/{websocket.go,websocket_test.go,ratelimit.go}`, `dataplane/behavior/behavior.go`, `dataplane/sitecfg/sitecfg.go` (+ test), `dataplane/cmd/lab-origin/responses.go` (`/lab/ws`), `web/src/api.ts`, `web/src/pages/Sites.tsx` |
| Migrations | None |
| Tests | **Unit (race), with a real WebSocket origin:** echo; attack → 1008 and never delivered to the origin; monitor mode passes and records; attack split across fragments with a ping between → 1008; oversized message and oversized fragments → 1009; unmasked client frame, reserved bits, stray continuation, fragmented control → 1002; invalid UTF-8 → 1007; rate → 1008; connection limit → 503 and the slot released; extensions offer removed; plain requests handed on.<br>**Rendering:** sitecfg. **Lab:** handshake 101, offer removed, echo, SQLi → 1008, XSS split across fragments → 1008, oversized → 1009, events without content (rules 941xxx in the event data) |
| Results | Messages are inspected with the full CRS of the site |
| Residual risk | No compression (bandwidth). Binary messages that are not UTF-8 are not inspected. Origin messages are only recorded. One compiled rule set more per WebSocket site (memory). The connection bound is per node |
| Final state | **PARCIALMENTE RESUELTA** |

### L-014 — Response inspection

| | |
|---|---|
| Previous state | Inactive for every site |
| Technical cause | `SecResponseBodyAccess Off` in the template |
| Solution | **Policy:** `response_inspection` per site (enabled, `max_bytes` 1 KiB–4 MiB, `mime_types`; `text/event-stream` refused, media types validated) rendering `SecResponseBodyAccess On`, `SecResponseBodyMimeType`, `SecResponseBodyLimit` and `ProcessPartial`. **Compression:** the client's `Accept-Encoding` is not forwarded, so the transport asks for gzip only and decodes it before inspection. **Dashboard:** in the site editor |
| Files | `dataplane/sitecfg/sitecfg.go` (+ test), `web/src/api.ts`, `web/src/pages/Sites.tsx`, `dataplane/cmd/lab-origin/responses.go` |
| Migrations | None |
| Tests | **Unit:** off by default; directives rendered; invalid size, streaming type and directive injection through a media type refused.<br>**Lab:** SQL, Java and PHP error pages refused (403) where enabled and served where not; clean page, binary body and event stream served (stream first byte after 0.04 s, unbuffered); a gzip error page decoded and refused; the client's br/zstd never reach the origin; a leak after the first 512 KiB passes (limit measured); events with CRS 951230/959100. go-ftw (response rules on in the harness): 4,987/4,987 |
| Results | Data leakage rules active per site, with bounded memory |
| Residual risk | Leaks past the inspected size; origins answering with an unrequested encoding; latency and memory of buffering on the listed types |
| Final state | **RESUELTA**, with the limits stated |

### L-043 — OpenAPI coverage

| | |
|---|---|
| Previous state | Subset: path and query parameters, JSON bodies |
| Technical cause | Validator scope (Phase 7) |
| Solution | **Parameters:** header and cookie (Accept, Content-Type and Authorization ignored, as the specification says). **Bodies:** form and multipart (1,000 parts at most). **Formats:** email, date-time, date, time, uuid, ipv4, ipv6, uri, hostname, byte, int32, int64. **Keywords:** uniqueItems, exact multipleOf, not, true oneOf. **Proxy:** `waf_api` passes headers. **YAML:** conversion in the control plane (`POST /api/openapi/check`): anchors and aliases refused, size bounded, warnings returned. **Dashboard:** import in the site editor, which adds the document in log mode when the site has no API policy yet |
| Files | `dataplane/apischema/{apischema.go,coverage_test.go,apischema_test.go}`, `dataplane/caddy/wafbehavior/api.go`, `controlplane/api/{openapi.go,openapi_test.go,server.go,api_test.go}`, `controlplane/go.mod` (goccy/go-yaml, MIT, already in the proxy through Coraza), `web/src/pages/Sites.tsx` |
| Migrations | None |
| Tests | **Unit:** header and cookie (required, format, maximum, pattern; values never in violations); 14 formats and keywords, valid and invalid each; oneOf with zero or two matches; form (required, type, minimum, enum in array, maxLength, undeclared, repeated scalar); multipart (missing file, sizes, undeclared, too many parts, no boundary); compatibility of the Phase 7 entry point; YAML conversion (alias bomb, anchor, size, malformed).<br>**Lab:** YAML converted and enforced; missing or invalid header → 400; invalid email or undeclared field in a form → 400; valid requests served; YAML with anchors → 422 |
| Results | The validator covers the common shapes of REST APIs |
| Residual risk | Keywords and formats outside the list are not enforced; they are listed as warnings |
| Final state | **PARCIALMENTE RESUELTA** |

## Defects and findings during the stage

| Finding | Found by | Outcome |
|---|---|---|
| A lab VM freeze of about 16 h left the bench clock 16 h behind; apt refused the repository signatures and the image build failed | Stage 2 lab run | Clock stepped with chrony; lab runs now check the clock |
| Assumption corrected: an origin's gzip body is not a blind spot. The proxy's transport asks for gzip and decodes it before Coraza | Stage 2 lab run (the test expected the opposite) | Test and ADR describe the measured behaviour |
| Stage 1 test compared usage totals before every minute was ingested | Stage 1 e2e on the stage 2 images | Test waits for the full count |
