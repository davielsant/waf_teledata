# ADR-0017 — WebSocket message inspection, response inspection and wider OpenAPI coverage

**Status:** Accepted · 2026-12-17 (Phase 10, stage 2). Extends ADR-0004, ADR-0012 and ADR-0014.

## Context

- **L-004:** only the WebSocket upgrade request was inspected; Caddy's `reverse_proxy` then carried the connection.
- **L-014:** response bodies were never inspected (`SecResponseBodyAccess Off` for every site).
- **L-043:** the OpenAPI validator covered path and query parameters and JSON bodies only. It checked `oneOf` as `anyOf` and enforced no formats.

## Decisions

### 1. `waf_websocket` handler (in `wafbehavior`), per site, enabled by a `websocket` policy

**Where it sits.** It is placed after `coraza_waf`, so the upgrade request is inspected as before, and before `reverse_proxy`. For an upgrade it proxies the connection itself:

- **Origin request:** forwarded without `Sec-WebSocket-Extensions`. No compression is negotiated, so every message stays inspectable; a negotiated extension in the answer is refused.
- **Frame parsing (RFC 6455) in both directions:**
  - masking: required from the client, forbidden from the origin;
  - reserved bits must be zero;
  - control frames must be short and unfragmented, and are forwarded at once;
  - fragments are reassembled up to `max_message_bytes` (1009 beyond);
  - text messages must be UTF-8 (1007);
  - `messages_per_second` per direction (1008);
  - an idle timeout.
- **Message inspection.** Each complete client message is a synthetic Coraza transaction: a POST to the upgrade path. JSON messages use the JSON processor; any other message becomes the form field `message`. The site's own directives apply, rendered with the engine on and no audit log, so CRS, the paranoia level, exclusions and own rules all apply.
  - In block mode an attack closes the connection (1008) before the message reaches the origin.
  - In monitor mode it is recorded and passed.
- **Optional:** binary messages that are UTF-8 (`inspect_binary`), and origin messages (`inspect_server`, log only).
- **Fail closed:** an inspection error closes the connection (1011).
- **Slots and bounds.** After the handshake the connection is served outside the HTTP request, so a long-lived connection does not hold one of the site's inspection slots. Bounds per site and connection take their place: `max_connections` (1,000), message size and rate.
- **Events.** Rules 101200 (attack), 101201 (protocol), 101202 (limits) and 101203 (origin message). An event names the rule, the direction and the message number, never the content.
- **No new dependency.** The frame code is in the handler. Using `golang.org/x/net/websocket` or gorilla would not have helped, because the proxy must forward the frames unchanged.

### 2. Response inspection per site (`response_inspection`)

- **Directives:** `SecResponseBodyAccess On` with the site's media types (textual types by default; `text/event-stream` refused) and `SecResponseBodyLimit`, at most 4 MiB.
- **Limit action:** `ProcessPartial`. The first N bytes are inspected and the rest passes: no unbounded buffering.
- **Compression:** the client's `Accept-Encoding` is not forwarded (`header_up -Accept-Encoding`). The proxy's HTTP transport then asks the origin for gzip only and decodes it before Coraza sees the body. The client's other encodings (brotli, zstd), which could not be decoded for inspection, never reach the origin. Measured in the lab: a gzip error page is decoded and refused.
- **Off by default:** buffering responses adds latency and memory per request.

### 3. OpenAPI validator (`dataplane/apischema`)

- **Parameters:** header and cookie. `Accept`, `Content-Type` and `Authorization` are ignored, as OpenAPI says.
- **Bodies:**
  - `application/x-www-form-urlencoded`: repeated fields become arrays only where the schema declares an array.
  - `multipart/form-data`: fields and files, at most 1,000 parts.
- **Formats:** email, date-time, date, time, uuid, ipv4, ipv6, uri, hostname, byte, int32 and int64.
- **Keywords:** `uniqueItems`; `multipleOf` with exact rational arithmetic; `not`; and `oneOf` with its own semantics (exactly one match).
- **Warnings:** anything else keeps producing a warning, shown before a document is added.
- **YAML:** converted in the control plane (`POST /api/openapi/check`, goccy/go-yaml, already linked by Coraza). Anchors and aliases are refused (alias bombs), the size is bounded, and the result is compiled before the dashboard adds it to the site in log mode.

## Consequences

- A WebSocket site costs one more compiled copy of its rules in the proxy (CRS, tens of MB) and one synthetic transaction per message.
- Response inspection costs the buffered body, up to the site's limit, per request on the listed media types.
- **Not covered:**
  - compressed WebSocket messages, because the extension is removed;
  - origin messages, which are recorded only;
  - binary messages that are not UTF-8;
  - response bodies the origin compresses with an encoding other than gzip although only gzip was offered;
  - leaks after the inspected size;
  - OpenAPI keywords outside the list (for example `patternProperties`, `dependentRequired`, `discriminator` as validation) and non-local `$ref`.
