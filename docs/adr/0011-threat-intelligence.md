# ADR-0011 — Threat intelligence: feeds, decision rules and a signed snapshot channel

**Status:** Accepted · 2026-12-15 (Phase 4)

## Context

Phase 4 adds IP reputation from free feeds (roadmap doc 11). Two constraints shape it:

- **ADR-0001:** the data plane never calls the control plane while serving requests.
- **Threat model T-POI-1:** a poisoned or wrong feed must not block legitimate users.

Feed terms were checked in P0-07 (`docs/evidence/phase-0/licenses/data-sources-2026-12-14.md`).

## Decision

1. **Components.**

   | Component | Role |
   |---|---|
   | `intel-worker` | Downloads feeds into `threat_indicators`. Role `waf_intel`: feed indicators only, no tenant data. It is the only control-plane container with Internet egress (network `intel_egress`). It has no signing key and no bundles volume. |
   | `api` (holds the signing key) | Builds the snapshot every minute and when an operator changes something. Signs it as an intel bundle **only when its content changed**. |
   | `waf-agent` | Verifies the intel bundle on its own channel (`intel/inbox`). Refuses bad signatures, tampered files and downgrades. Installs `intel/snapshot.json` atomically. |
   | `waf_intel` (Caddy handler, ordered before every other handler) | Reloads the file every 5 s and matches the client address in memory. Caddy is never reloaded for intel changes. |

2. **Decision rules.** These are applied by the control plane in `controlplane/intel.Build`.

   | Case | Result |
   |---|---|
   | Address listed by a source with reliability ≥ 0.90 | Blocked by that source alone |
   | Address listed by two or more distinct sources | Blocked (corroboration) |
   | Address listed by a single source below 0.90 | Only scored: logged once per address every 10 minutes, never blocked |
   | Protected ranges (loopback, link-local, multicast, unspecified), allow sources and manual allow entries | Always win: `allow` entries take precedence in the data plane |
   | Feed prefix wider than /8 (IPv4) or /16 (IPv6) | Refused |
   | Manual block wider than /16 or /32, or touching a protected range | Refused |

3. **Expiry belongs to every entry.**
   - A feed entry lives for the source's TTL after it was last seen.
   - An entry that a successful fetch no longer lists expires at once.
   - A corroborated block expires when its second source expires.
   - The data plane ignores expired entries on its own, so a stale snapshot (control plane down) never keeps an address blocked past its expiry.
4. **Outages never reduce protection early.**
   - A failed or empty fetch only records `last_error`; indicators keep their expiry.
   - The data plane keeps enforcing its last good snapshot through feed, database or API outages.
   - A missing snapshot means no reputation entries; CRS inspection is unaffected.
   - A corrupt snapshot is ignored and the previous one stays in force.
5. **Sources shipped.**

   | Source | Reliability | State | Schedule |
   |---|---|---|---|
   | Spamhaus DROP v4/v6 (category C) | 0.95 | On | Daily (at most one download per day; the attempt is recorded before fetching) |
   | Tor bulk exit list (B) | 0.30 | On | Fetched live by each installation; score only |
   | Googlebot / Bingbot ranges (B, terms not re-read) | — (allow) | Off until reviewed | — |
   | Manual block / allow | 1.0 | Always on | — |

   abuse.ch feeds stay excluded (P0-07). Administrators can add feeds, but must record the terms. URLs must be https and resolve to public addresses: checked when stored, at connect time and on every redirect (T-ADM-4). Lab settings `INTEL_ALLOW_PRIVATE` / `INTEL_ALLOW_HTTP` relax this for lab feeds only.
6. **Visibility.**
   - Intel decisions become redacted security events: rule 100900 block, 100901 signal, category `reputation-ip`, engine `waf_intel`.
   - Detection-mode sites log intel matches instead of blocking. A site can set `intel: monitor` or `intel: off`.
   - Changes to sources and manual entries are audited per organization.

## Consequences

- Intel updates reach the proxy within about 1 minute (API build) + 5 s (agent) + 5 s (reload), without a Caddy reload or probes.
- Each successful feed refresh extends expiries, so a new snapshot is signed at most once per refresh of any enabled feed (hourly with the shipped sources; every minute in the lab, whose fixture feeds refresh every 60 s).
- Intel tables are node-wide in Stage 1. An operator of any organization on the node can add manual entries that apply to every site on the node (L-032, same model as publication L-030).
- Scores are recorded but not yet combined with behaviour (Phase 5).
