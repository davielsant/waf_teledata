-- Phase 10 stage 7 (ADR-0021, L-050): node pools. Every node belongs to one pool; an organization
-- placed in a dedicated pool is published only to that pool's nodes and leaves every other node.
-- NULL keeps an organization on the shared pool (every node in pool 'shared', the default).
ALTER TABLE waf_nodes ADD COLUMN pool text NOT NULL DEFAULT 'shared' CHECK (pool ~ '^[a-z0-9][a-z0-9-]{1,62}$');
GRANT UPDATE (pool) ON waf_nodes TO waf_api;

ALTER TABLE organizations ADD COLUMN node_pool text NULL CHECK (node_pool ~ '^[a-z0-9][a-z0-9-]{1,62}$' AND node_pool <> 'shared');
GRANT UPDATE (node_pool) ON organizations TO waf_api;

-- Sites published per pool, for the publication history (pool -> site count).
ALTER TABLE bundle_publications ADD COLUMN pools jsonb NOT NULL DEFAULT '{}'::jsonb;

DROP FUNCTION node_site_configs();
CREATE FUNCTION node_site_configs() RETURNS TABLE (org_id uuid, name text, config jsonb, org_max_inspections integer, node_pool text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
    SELECT s.org_id, s.name, s.published_config, o.max_inspections, coalesce(o.node_pool, 'shared')
    FROM sites s JOIN organizations o ON o.id = s.org_id AND o.status = 'active'
    WHERE s.published_config IS NOT NULL ORDER BY s.name
$$;
REVOKE ALL ON FUNCTION node_site_configs() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION node_site_configs() TO waf_api;

DROP FUNCTION platform_orgs();
CREATE FUNCTION platform_orgs()
RETURNS TABLE (id uuid, name text, slug text, status text, provider boolean, created_at timestamptz, users bigint, sites bigint,
               last_publication timestamptz, max_inspections integer, node_pool text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = public AS $$
#variable_conflict use_column
BEGIN
    PERFORM set_config('waf.definer', 'platform', true);
    RETURN QUERY
    SELECT o.id, o.name, o.slug, o.status, o.provider, o.created_at,
           (SELECT count(*) FROM users u WHERE u.org_id = o.id AND u.status = 'active'),
           (SELECT count(*) FROM sites s WHERE s.org_id = o.id AND s.status = 'active'),
           (SELECT max(created_at) FROM bundle_publications b WHERE b.org_id = o.id),
           o.max_inspections, o.node_pool
    FROM organizations o ORDER BY o.provider DESC, o.name;
    PERFORM set_config('waf.definer', '', true);
END $$;
REVOKE ALL ON FUNCTION platform_orgs() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION platform_orgs() TO waf_api;
