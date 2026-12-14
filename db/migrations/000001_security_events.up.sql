-- Phase 2: organizations, sites (minimal) and the security event store (doc 05 §3, ADR-0005, ADR-0006).
-- Roles waf_migrator (owner) and waf_ingestor are created by deploy/postgres/init-roles.sh.

CREATE TABLE organizations (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name       text NOT NULL,
    slug       text NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9][a-z0-9-]{1,62}$'),
    status     text NOT NULL DEFAULT 'active',
    created_at timestamptz NOT NULL DEFAULT now()
);

-- Stage 1 default organization (ADR-0006: shared schema, org_id + RLS from day one).
INSERT INTO organizations (id, name, slug) VALUES ('00000000-0000-0000-0000-000000000001', 'Teledata', 'teledata');

CREATE TABLE sites (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id     uuid NOT NULL REFERENCES organizations(id),
    name       text NOT NULL CHECK (name ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
    status     text NOT NULL DEFAULT 'active',
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, name),
    UNIQUE (name) -- site names are the key of data-plane events in Stage 1
);
ALTER TABLE sites ENABLE ROW LEVEL SECURITY;
ALTER TABLE sites FORCE ROW LEVEL SECURITY;
CREATE POLICY sites_org_isolation ON sites
    USING (org_id = nullif(current_setting('app.org_id', true), '')::uuid)
    WITH CHECK (org_id = nullif(current_setting('app.org_id', true), '')::uuid);
-- The ingestor maps site names to organizations across tenants (doc 05 §2: SELECT for lookup only).
CREATE POLICY sites_ingestor_lookup ON sites FOR SELECT TO waf_ingestor USING (true);

CREATE TABLE security_events (
    org_id        uuid        NOT NULL REFERENCES organizations(id),
    site_id       uuid        NULL REFERENCES sites(id),
    site_name     text        NOT NULL,
    ts            timestamptz NOT NULL,
    event_id      text        NOT NULL,
    host          text        NOT NULL DEFAULT '',
    src_ip        inet        NULL,
    method        text        NOT NULL DEFAULT '',
    uri           text        NOT NULL DEFAULT '',
    status        smallint    NULL,
    action        text        NOT NULL CHECK (action IN ('blocked', 'detected')),
    engine        text        NOT NULL DEFAULT '',
    severity      text        NOT NULL DEFAULT '',
    anomaly_score integer     NULL,
    rule_ids      integer[]   NOT NULL DEFAULT '{}',
    category      text        NOT NULL DEFAULT '',
    user_agent    text        NOT NULL DEFAULT '',
    detail        jsonb       NOT NULL DEFAULT '{}'::jsonb,
    ingested_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (ts, event_id)
) PARTITION BY RANGE (ts);

-- Catch-all so an event is never lost because its day partition does not exist yet.
CREATE TABLE security_events_default PARTITION OF security_events DEFAULT;

CREATE INDEX security_events_org_ts ON security_events (org_id, ts DESC);
CREATE INDEX security_events_site_ts ON security_events (site_name, ts DESC);

ALTER TABLE security_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE security_events FORCE ROW LEVEL SECURITY;
CREATE POLICY security_events_org_isolation ON security_events
    USING (org_id = nullif(current_setting('app.org_id', true), '')::uuid)
    WITH CHECK (org_id = nullif(current_setting('app.org_id', true), '')::uuid);

-- Daily partitions, created ahead by the ingestor through this definer function (it needs no DDL rights).
CREATE FUNCTION ensure_security_event_partitions(from_day date, days integer) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE
    d date;
    created integer := 0;
    part text;
BEGIN
    IF days < 1 OR days > 31 THEN
        RAISE EXCEPTION 'days must be 1..31';
    END IF;
    FOR i IN 0 .. days - 1 LOOP
        d := from_day + i;
        part := 'security_events_' || to_char(d, 'YYYYMMDD');
        IF to_regclass(part) IS NULL THEN
            EXECUTE format('CREATE TABLE %I PARTITION OF security_events FOR VALUES FROM (%L) TO (%L)',
                           part, d, d + 1);
            created := created + 1;
        END IF;
    END LOOP;
    RETURN created;
END $$;
REVOKE ALL ON FUNCTION ensure_security_event_partitions(date, integer) FROM PUBLIC;

GRANT USAGE ON SCHEMA public TO waf_ingestor;
GRANT SELECT ON organizations TO waf_ingestor;
GRANT SELECT ON sites TO waf_ingestor;
GRANT INSERT ON security_events TO waf_ingestor;
GRANT EXECUTE ON FUNCTION ensure_security_event_partitions(date, integer) TO waf_ingestor;
