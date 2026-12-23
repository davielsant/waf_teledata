-- Reverts 000012: every organization goes back to every node at the next publication.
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

DROP FUNCTION node_site_configs();
CREATE FUNCTION node_site_configs() RETURNS TABLE (org_id uuid, name text, config jsonb, org_max_inspections integer)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
    SELECT s.org_id, s.name, s.published_config, o.max_inspections FROM sites s JOIN organizations o ON o.id = s.org_id AND o.status = 'active'
    WHERE s.published_config IS NOT NULL ORDER BY s.name
$$;
REVOKE ALL ON FUNCTION node_site_configs() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION node_site_configs() TO waf_api;

ALTER TABLE bundle_publications DROP COLUMN pools;
ALTER TABLE organizations DROP COLUMN node_pool;
ALTER TABLE waf_nodes DROP COLUMN pool;
