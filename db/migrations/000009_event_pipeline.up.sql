-- Effective status of security events (L-023) and event pipeline health (L-024).

-- 1. Where an event's status came from: the WAF's refusal, the proxy (no response from the
-- origin), or the origin's own response. NULL when unknown (never guessed).
ALTER TABLE security_events ADD COLUMN status_source text NULL CHECK (status_source IN ('waf', 'proxy', 'origin'));

-- 2. Per site and minute: events dropped by the proxy (buffer or spool full, disk low), lines
-- waiting in its spool queue, and how full the spool directory was (percent).
ALTER TABLE usage_records
    ADD COLUMN events_dropped bigint   NOT NULL DEFAULT 0 CHECK (events_dropped >= 0),
    ADD COLUMN events_queued  integer  NOT NULL DEFAULT 0 CHECK (events_queued >= 0),
    ADD COLUMN spool_pct      smallint NOT NULL DEFAULT 0 CHECK (spool_pct BETWEEN 0 AND 100);

-- 3. The platform view adds dropped events and the fullest spool per organization.
DROP FUNCTION platform_usage(timestamptz);
CREATE FUNCTION platform_usage(since timestamptz)
RETURNS TABLE (org_id uuid, requests bigint, blocked bigint, detected bigint, refused bigint, events_dropped bigint, spool_pct integer)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = public AS $$
#variable_conflict use_column
BEGIN
    PERFORM set_config('waf.definer', 'platform', true);
    RETURN QUERY
    SELECT o.id,
           coalesce((SELECT sum(u.requests) FROM usage_records u WHERE u.org_id = o.id AND u.ts >= since), 0)::bigint,
           (SELECT count(*) FROM security_events e WHERE e.org_id = o.id AND e.ts >= since AND e.action = 'blocked'),
           (SELECT count(*) FROM security_events e WHERE e.org_id = o.id AND e.ts >= since AND e.action = 'detected'),
           coalesce((SELECT sum(u.refused_site + u.refused_org + u.refused_node) FROM usage_records u WHERE u.org_id = o.id AND u.ts >= since), 0)::bigint,
           coalesce((SELECT sum(u.events_dropped) FROM usage_records u WHERE u.org_id = o.id AND u.ts >= since), 0)::bigint,
           coalesce((SELECT max(u.spool_pct) FROM usage_records u WHERE u.org_id = o.id AND u.ts >= since), 0)::integer
    FROM organizations o ORDER BY o.name;
    PERFORM set_config('waf.definer', '', true);
END $$;
REVOKE ALL ON FUNCTION platform_usage(timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION platform_usage(timestamptz) TO waf_api;
