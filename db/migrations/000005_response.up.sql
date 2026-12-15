-- Phase 7: controlled automatic response (ADR-0014). Automatic blocks are threat-intel indicators of
-- the built-in source "auto-response" (node-wide, like all intel: L-032) with their own expiry.

INSERT INTO intel_sources (name, kind, format, url, reliability, enabled, interval_seconds, ttl_seconds, terms, builtin) VALUES
 ('auto-response', 'manual', 'manual', NULL, 1.00, true, 86400, 86400,
  'Temporary blocks decided by the response engine from recorded attacks (audited, bounded, expiring).', true);

CREATE TABLE response_settings (
    org_id              uuid PRIMARY KEY REFERENCES organizations(id),
    -- off: nothing; monitor: record what would be blocked; enforce: block within the limits.
    mode                text NOT NULL DEFAULT 'monitor' CHECK (mode IN ('off', 'monitor', 'enforce')),
    block_minutes       integer NOT NULL DEFAULT 60 CHECK (block_minutes BETWEEN 1 AND 1440),
    max_blocks_per_hour integer NOT NULL DEFAULT 20 CHECK (max_blocks_per_hour BETWEEN 1 AND 1000),
    attack_events       integer NOT NULL DEFAULT 10 CHECK (attack_events BETWEEN 2 AND 10000),
    escalate_after      integer NOT NULL DEFAULT 5 CHECK (escalate_after BETWEEN 2 AND 256),
    protected_ranges    cidr[] NOT NULL DEFAULT '{}',
    updated_at          timestamptz NOT NULL DEFAULT now(),
    updated_by          uuid NULL REFERENCES users(id)
);

CREATE TABLE response_actions (
    id           bigserial PRIMARY KEY,
    org_id       uuid NOT NULL REFERENCES organizations(id),
    trigger      text NOT NULL CHECK (trigger IN ('attack-burst', 'brute-force', 'escalation')),
    cidr         cidr NOT NULL,
    -- monitor: would have blocked (mode monitor); pending: over the hourly limit, waits for a person;
    -- active: enforced until expires_at; expired / revoked / rejected: over.
    state        text NOT NULL CHECK (state IN ('monitor', 'pending', 'active', 'expired', 'revoked', 'rejected')),
    reason       text NOT NULL,
    evidence     jsonb NOT NULL DEFAULT '{}'::jsonb,
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    decided_by   uuid NULL REFERENCES users(id),
    decided_at   timestamptz NULL,
    revoked_by   uuid NULL REFERENCES users(id),
    revoked_at   timestamptz NULL,
    -- Hard limit, independent of the code: never wider than /24 (IPv4) or /48 (IPv6).
    CONSTRAINT response_actions_prefix_limit CHECK ((family(cidr) = 4 AND masklen(cidr) >= 24) OR (family(cidr) = 6 AND masklen(cidr) >= 48)),
    CONSTRAINT response_actions_expiry_limit CHECK (expires_at <= created_at + interval '24 hours')
);
CREATE INDEX response_actions_state ON response_actions (org_id, state, expires_at);

DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['response_settings', 'response_actions'] LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format('CREATE POLICY %I ON %I USING (org_id = nullif(current_setting(''app.org_id'', true), '''')::uuid) '
                       'WITH CHECK (org_id = nullif(current_setting(''app.org_id'', true), '''')::uuid)', t || '_org_isolation', t);
    END LOOP;
END $$;

GRANT SELECT, INSERT, UPDATE ON response_settings TO waf_api;
GRANT SELECT, INSERT ON response_actions TO waf_api;
GRANT UPDATE (state, expires_at, decided_by, decided_at, revoked_by, revoked_at) ON response_actions TO waf_api;
GRANT USAGE ON SEQUENCE response_actions_id_seq TO waf_api;
-- The API (which runs the engine) already writes manual intel entries; automatic blocks need the
-- same indicator rights, granted in 000003.
