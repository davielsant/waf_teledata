-- Reverts 000009: the 000008 definition of platform_usage, then the columns.
DROP FUNCTION platform_usage(timestamptz);
CREATE FUNCTION platform_usage(since timestamptz)
RETURNS TABLE (org_id uuid, requests bigint, blocked bigint, detected bigint, refused bigint)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = public AS $$
#variable_conflict use_column
BEGIN
    PERFORM set_config('waf.definer', 'platform', true);
    RETURN QUERY
    SELECT o.id,
           coalesce((SELECT sum(u.requests) FROM usage_records u WHERE u.org_id = o.id AND u.ts >= since), 0)::bigint,
           (SELECT count(*) FROM security_events e WHERE e.org_id = o.id AND e.ts >= since AND e.action = 'blocked'),
           (SELECT count(*) FROM security_events e WHERE e.org_id = o.id AND e.ts >= since AND e.action = 'detected'),
           coalesce((SELECT sum(u.refused_site + u.refused_org + u.refused_node) FROM usage_records u WHERE u.org_id = o.id AND u.ts >= since), 0)::bigint
    FROM organizations o ORDER BY o.name;
    PERFORM set_config('waf.definer', '', true);
END $$;
REVOKE ALL ON FUNCTION platform_usage(timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION platform_usage(timestamptz) TO waf_api;
ALTER TABLE usage_records DROP COLUMN events_dropped, DROP COLUMN events_queued, DROP COLUMN spool_pct;
ALTER TABLE security_events DROP COLUMN status_source;
