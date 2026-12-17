-- Reverts 000008: the 000007 definitions of the functions, then the columns.
DROP FUNCTION platform_usage(timestamptz);
CREATE FUNCTION platform_usage(since timestamptz)
RETURNS TABLE (org_id uuid, requests bigint, blocked bigint, detected bigint)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = public AS $$
#variable_conflict use_column
BEGIN
    PERFORM set_config('waf.definer', 'platform', true);
    RETURN QUERY
    SELECT o.id,
           coalesce((SELECT sum(u.requests) FROM usage_records u WHERE u.org_id = o.id AND u.ts >= since), 0)::bigint,
           (SELECT count(*) FROM security_events e WHERE e.org_id = o.id AND e.ts >= since AND e.action = 'blocked'),
           (SELECT count(*) FROM security_events e WHERE e.org_id = o.id AND e.ts >= since AND e.action = 'detected')
    FROM organizations o ORDER BY o.name;
    PERFORM set_config('waf.definer', '', true);
END $$;
REVOKE ALL ON FUNCTION platform_usage(timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION platform_usage(timestamptz) TO waf_api;
DROP FUNCTION platform_orgs();
CREATE FUNCTION platform_orgs()
RETURNS TABLE (id uuid, name text, slug text, status text, provider boolean, created_at timestamptz, users bigint, sites bigint, last_publication timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = public AS $$
#variable_conflict use_column
BEGIN
    PERFORM set_config('waf.definer', 'platform', true);
    RETURN QUERY
    SELECT o.id, o.name, o.slug, o.status, o.provider, o.created_at,
           (SELECT count(*) FROM users u WHERE u.org_id = o.id AND u.status = 'active'),
           (SELECT count(*) FROM sites s WHERE s.org_id = o.id AND s.status = 'active'),
           (SELECT max(created_at) FROM bundle_publications b WHERE b.org_id = o.id)
    FROM organizations o ORDER BY o.provider DESC, o.name;
    PERFORM set_config('waf.definer', '', true);
END $$;
REVOKE ALL ON FUNCTION platform_orgs() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION platform_orgs() TO waf_api;
DROP FUNCTION node_site_configs();
CREATE FUNCTION node_site_configs() RETURNS TABLE (org_id uuid, name text, config jsonb)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
    SELECT s.org_id, s.name, s.published_config FROM sites s JOIN organizations o ON o.id = s.org_id AND o.status = 'active'
    WHERE s.published_config IS NOT NULL ORDER BY s.name
$$;
REVOKE ALL ON FUNCTION node_site_configs() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION node_site_configs() TO waf_api;
ALTER TABLE usage_records DROP COLUMN refused_site, DROP COLUMN refused_org, DROP COLUMN refused_node, DROP COLUMN wait_ms,
    DROP COLUMN peak_inflight, DROP COLUMN inspect_limit;
REVOKE UPDATE (max_inspections) ON organizations FROM waf_api;
ALTER TABLE organizations DROP COLUMN max_inspections;
