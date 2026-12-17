-- Inspection load (L-018) and per-organization share of a node (L-050).

-- 1. The platform may bound how many requests one organization has in inspection at once on a node
-- (all its sites together). NULL: no organization bound (the site and node bounds still apply).
ALTER TABLE organizations ADD COLUMN max_inspections integer NULL CHECK (max_inspections BETWEEN 1 AND 4096);
GRANT UPDATE (max_inspections) ON organizations TO waf_api;

-- 2. Inspection load per site and minute, reported with the request count by the proxy.
ALTER TABLE usage_records
    ADD COLUMN refused_site  bigint  NOT NULL DEFAULT 0 CHECK (refused_site >= 0),
    ADD COLUMN refused_org   bigint  NOT NULL DEFAULT 0 CHECK (refused_org >= 0),
    ADD COLUMN refused_node  bigint  NOT NULL DEFAULT 0 CHECK (refused_node >= 0),
    ADD COLUMN wait_ms       bigint  NOT NULL DEFAULT 0 CHECK (wait_ms >= 0),
    ADD COLUMN peak_inflight integer NOT NULL DEFAULT 0 CHECK (peak_inflight >= 0),
    ADD COLUMN inspect_limit integer NOT NULL DEFAULT 0 CHECK (inspect_limit >= 0);

-- 3. Publication renders the organization bound into every site of that organization.
DROP FUNCTION node_site_configs();
CREATE FUNCTION node_site_configs() RETURNS TABLE (org_id uuid, name text, config jsonb, org_max_inspections integer)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
    SELECT s.org_id, s.name, s.published_config, o.max_inspections FROM sites s JOIN organizations o ON o.id = s.org_id AND o.status = 'active'
    WHERE s.published_config IS NOT NULL ORDER BY s.name
$$;
REVOKE ALL ON FUNCTION node_site_configs() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION node_site_configs() TO waf_api;

-- 4. The platform views show the bound and the refusals.
DROP FUNCTION platform_orgs();
CREATE FUNCTION platform_orgs()
RETURNS TABLE (id uuid, name text, slug text, status text, provider boolean, created_at timestamptz, users bigint, sites bigint,
               last_publication timestamptz, max_inspections integer)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = public AS $$
#variable_conflict use_column
BEGIN
    PERFORM set_config('waf.definer', 'platform', true);
    RETURN QUERY
    SELECT o.id, o.name, o.slug, o.status, o.provider, o.created_at,
           (SELECT count(*) FROM users u WHERE u.org_id = o.id AND u.status = 'active'),
           (SELECT count(*) FROM sites s WHERE s.org_id = o.id AND s.status = 'active'),
           (SELECT max(created_at) FROM bundle_publications b WHERE b.org_id = o.id),
           o.max_inspections
    FROM organizations o ORDER BY o.provider DESC, o.name;
    PERFORM set_config('waf.definer', '', true);
END $$;
REVOKE ALL ON FUNCTION platform_orgs() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION platform_orgs() TO waf_api;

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
