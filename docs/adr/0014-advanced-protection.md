# ADR-0014 — Advanced protection: API schemas, challenges, controlled automatic response

**Status:** Accepted · 2026-12-15 (Phase 7)

## Context

Phase 7 (roadmap doc 11) adds API security (OpenAPI import, schema validation), challenges and an advanced response engine. An optional local LLM is also listed. Required evidence:
- schema-violation tests;
- response-limit tests ("cannot block more than /24 automatically", etc.).

Constraints:
- nothing on the request path calls another service (ADR-0001);
- no paid service, so no third-party CAPTCHA (CLAUDE.md rule 5);
- request values are never logged (rule 10);
- automatic blocking must not become a self-inflicted denial of service (threat model T-POI-1).

## Decision

1. **API schema validation (`waf_api`, a third handler in `wafbehavior`)**, ordered after `waf_bot` and before `inspect_limit` and Coraza.
   - **Configuration.** A site lists `api_security.schemas`, each with:
     - `path_prefix`;
     - an OpenAPI 3.0/3.1 document (JSON);
     - `unknown_paths` (`block`, the default, or `allow`).

     The document is part of the site configuration, so it is validated by the dashboard and shipped in the signed bundle (`behavior/<site>.json`).
   - **Compilation.** `dataplane/apischema` compiles the document when the configuration is saved, and again at load time in the proxy. An invalid document fails the bundle, which keeps the last good one. Supported:
     - paths with `{param}` templates and their operations;
     - path and query parameters;
     - required JSON request bodies;
     - local `$ref`;
     - the keywords `type` (and 3.0 `nullable`), `enum`, `const`, `minLength`, `maxLength`, `pattern` (RE2), `minimum`, `maximum`, `exclusiveMinimum`, `exclusiveMaximum`, `items`, `minItems`, `maxItems`, `properties`, `required`, `additionalProperties`, `allOf`, `anyOf`, `oneOf` (checked as `anyOf`).

     Other keywords and formats are ignored, and the compiler lists them in a warning. YAML documents must be converted to JSON first.
   - **Enforcement.** A request under a schema's prefix fails when:
     - its path or method is not declared (unless `unknown_paths: allow`);
     - a parameter or the JSON body violates the schema;
     - the body is not JSON where JSON is declared.

     Blocking sites answer 400; detection-mode sites and `mode: log` only record. The request body is read up to the site's body limit and handed on unchanged to Coraza.
   - **Events.** Category `api-schema`, rules 101100–101102. They name the JSON pointer and the keyword (for example `body /age: maximum`), never the value.
2. **Adaptive challenges (`waf_bot` mode `challenge`).** Self-hosted proof of work; no external service.
   - **Who gets challenged:**
     - a page navigation (GET/HEAD accepting `text/html`) whose bot score is at or above `challenge.score` (default 50) and below `block_score` gets a challenge page;
     - scores at or above `block_score` are refused as in block mode;
     - other requests in the challenge band are logged only, since they cannot run a page.
   - **Adaptive:** while `waf_ratelimit` reports a traffic spike on the site (the Phase 5 baseline, shared in process), the threshold drops to `challenge.spike_score` (default 20).
   - **The page.** A small HTML page with a nonce-bound inline script under a strict CSP. It finds `n` such that SHA-256(`challenge:n`) has `difficulty` leading zero bits (default 14), then calls `/.well-known/waf-challenge`.
   - **The challenge** is HMAC-signed. It binds the site, a hash of the client address, the issue time (valid 5 minutes) and the difficulty.
   - **Verification** checks the signature, freshness, address and work. It then sets `__waf_clearance` (HttpOnly, Secure, SameSite=Lax; `ttl_minutes`, default 30). The cookie is HMAC-signed over the site, the address hash, the User-Agent hash and the expiry. Verification then redirects to the original path; only a relative path is accepted, so it cannot be an open redirect.
   - **Effect of a clearance:** the request skips the challenge, but scores at or above `block_score` are still refused.
   - **The HMAC key** is random per proxy process: a restart only means one more challenge.
   - **The endpoint** is answered by the WAF itself and never reaches the origin.
3. **Controlled automatic response** (an API loop; ADR-0011 snapshot channel).
   - **Triggers**, read from recorded events every minute, per organization:
     - **attack burst:** ≥ `attack_events` (default 10) attack events from one address in 10 minutes;
     - **repeated brute force:** ≥ 3 brute-force events from one address in an hour;
     - **escalation:** ≥ `escalate_after` (default 5) addresses with active automatic blocks inside one /24 (IPv4) or /48 (IPv6) turn into a block of that prefix.
   - **Action.** The only automatic action is a temporary block (`block_temp`). It is written as an indicator of the built-in source `auto-response` (reliability 1.0, so it blocks alone) with its own expiry, and enforced by the next intel snapshot. The data plane already expires entries by itself.
   - **Limits** (`response_settings`, per organization), checked before every action:
     - mode `off`, `monitor` (default: record what would be done) or `enforce`;
     - a prefix is never wider than /24 (IPv4) or /48 (IPv6) — a hard limit, not a setting;
     - at most `max_blocks_per_hour` automatic blocks (default 20); beyond it actions wait as `pending` for a person;
     - TTL from `block_minutes` (default 60), capped at 24 hours;
     - never inside protected ranges: built-in, the node's `TRUSTED_PROXIES`, active allow entries (crawlers, `manual-allow`) and the organization's `protected_ranges`;
     - never twice for an address already covered by an active block.
   - **People.** Operators approve pending actions (the same limits apply) or revoke active ones (the indicator expires at once). Every action, automatic or human, is audited.
4. **Local LLM: not adopted.** It is optional in the roadmap, and nothing in this phase depends on it. An LLM would need a model licence review (inventory §2) and the same untrusted-input handling as ADR-0007.

## Consequences

- **Schema coverage.** API schema validation is a positive model: an incomplete document breaks its API until it is fixed. That is why detection-mode sites and `mode: log` exist. Header, cookie and multipart parameters are not validated (L-043).
- **Challenges need a browser.** API clients and scripts in the challenge band are not challenged (L-044). Clearance is per address, so a client behind a NAT gateway shares it.
- **Automatic blocks are node-wide**, like all intel (L-032). They are temporary and bounded, but a burst of attacks spoofing a shared address (for example a carrier-grade NAT) can block its legitimate users for the block time (L-045).
