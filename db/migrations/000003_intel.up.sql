-- Phase 4: threat intelligence (ADR-0011). Intel is node-wide in Stage 1 (shared by every
-- organization on the node, like publication, L-030); writes are audited per organization by the API.

CREATE TABLE intel_sources (
    id               serial      PRIMARY KEY,
    name             text        NOT NULL UNIQUE CHECK (name ~ '^[a-z0-9][a-z0-9-]{1,62}$'),
    kind             text        NOT NULL CHECK (kind IN ('feed', 'allow', 'manual')),
    format           text        NOT NULL CHECK (format IN ('spamhaus-drop-json', 'ip-list', 'prefixes-json', 'manual')),
    url              text        CHECK (url IS NULL OR (length(url) <= 2000 AND url ~ '^https?://[^[:space:]]+$')),
    -- 0-1. A source at or above the block threshold (0.90) can block alone; below it an address
    -- blocks only when two or more sources list it (threat model T-POI-1).
    reliability      numeric(3,2) NOT NULL CHECK (reliability BETWEEN 0 AND 1),
    enabled          boolean     NOT NULL DEFAULT false,
    interval_seconds integer     NOT NULL DEFAULT 86400 CHECK (interval_seconds BETWEEN 60 AND 604800),
    ttl_seconds      integer     NOT NULL DEFAULT 604800 CHECK (ttl_seconds BETWEEN 60 AND 31536000),
    terms            text        NOT NULL,  -- licence / terms summary and required attribution
    builtin          boolean     NOT NULL DEFAULT false,
    last_attempt_at  timestamptz,
    last_success_at  timestamptz,
    last_error       text,
    last_count       integer,
    updated_at       timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT intel_sources_manual_format CHECK ((format = 'manual') = (kind = 'manual' OR name = 'manual-allow')),
    CHECK (format = 'manual' OR url IS NOT NULL)
);

CREATE TABLE threat_indicators (
    id          bigserial   UNIQUE,
    source_id   integer     NOT NULL REFERENCES intel_sources ON DELETE CASCADE,
    cidr        cidr        NOT NULL,
    first_seen  timestamptz NOT NULL,
    last_seen   timestamptz NOT NULL,
    expires_at  timestamptz NOT NULL,
    note        text        CHECK (note IS NULL OR length(note) <= 200),
    created_by  uuid,
    PRIMARY KEY (source_id, cidr)
);
CREATE INDEX threat_indicators_expires ON threat_indicators (expires_at);
CREATE INDEX threat_indicators_cidr ON threat_indicators USING gist (cidr inet_ops);

CREATE TABLE intel_snapshots (
    version        text        PRIMARY KEY,
    created_at     timestamptz NOT NULL,
    content_sha256 text        NOT NULL,
    entries        integer     NOT NULL,
    blocks         integer     NOT NULL,
    scores         integer     NOT NULL,
    allows         integer     NOT NULL
);

-- Built-in sources. Terms: docs/evidence/phase-0/licenses/data-sources-2026-12-14.md.
INSERT INTO intel_sources (name, kind, format, url, reliability, enabled, interval_seconds, ttl_seconds, terms, builtin) VALUES
 ('spamhaus-drop-v4', 'feed', 'spamhaus-drop-json', 'https://www.spamhaus.org/drop/drop_v4.json', 0.95, true, 86400, 604800,
  'Spamhaus DROP: free for any use; credit The Spamhaus Project when used in a product; at most one download per day.', true),
 ('spamhaus-drop-v6', 'feed', 'spamhaus-drop-json', 'https://www.spamhaus.org/drop/drop_v6.json', 0.95, true, 86400, 604800,
  'Spamhaus DROP: free for any use; credit The Spamhaus Project when used in a product; at most one download per day.', true),
 ('tor-exits', 'feed', 'ip-list', 'https://check.torproject.org/torbulkexitlist', 0.30, true, 3600, 21600,
  'Tor Project bulk exit list: no published terms (category B). Fetched live by this installation as a scoring signal only; never redistributed.', true),
 ('googlebot', 'allow', 'prefixes-json', 'https://developers.google.com/static/search/apis/ipranges/googlebot.json', 1.00, false, 86400, 604800,
  'Google crawler ranges: terms not re-read (category B). Disabled until reviewed; when enabled the ranges are never blocked.', true),
 ('bingbot', 'allow', 'prefixes-json', 'https://www.bing.com/toolbox/bingbot.json', 1.00, false, 86400, 604800,
  'Bing crawler ranges: terms not re-read (category B). Disabled until reviewed; when enabled the ranges are never blocked.', true),
 ('manual', 'manual', 'manual', NULL, 1.00, true, 86400, 604800, 'Entries added by operators in the dashboard (audited).', true),
 ('manual-allow', 'allow', 'manual', NULL, 1.00, true, 86400, 604800, 'Allowlist entries added by operators in the dashboard (audited).', true);

-- waf_intel (intel-worker): reads sources, records fetch results, maintains feed indicators. It has
-- no access to tenant data, users, sessions, audit or bundles, and no signing key.
GRANT USAGE ON SCHEMA public TO waf_intel;
GRANT SELECT ON intel_sources TO waf_intel;
GRANT UPDATE (last_attempt_at, last_success_at, last_error, last_count) ON intel_sources TO waf_intel;
GRANT SELECT, INSERT, UPDATE, DELETE ON threat_indicators TO waf_intel;
GRANT USAGE ON SEQUENCE threat_indicators_id_seq TO waf_intel;

-- waf_api: dashboard management of sources and manual entries, and snapshot publication.
GRANT SELECT, INSERT ON intel_sources TO waf_api;
GRANT UPDATE (enabled, reliability, interval_seconds, ttl_seconds, url, updated_at) ON intel_sources TO waf_api;
GRANT USAGE ON SEQUENCE intel_sources_id_seq TO waf_api;
GRANT SELECT, INSERT, UPDATE ON threat_indicators TO waf_api;
GRANT USAGE ON SEQUENCE threat_indicators_id_seq TO waf_api;
GRANT SELECT, INSERT ON intel_snapshots TO waf_api;
