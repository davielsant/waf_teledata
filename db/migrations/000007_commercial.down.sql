DROP FUNCTION IF EXISTS platform_usage(timestamptz);
DROP POLICY IF EXISTS security_events_owner_read ON security_events;
DROP TABLE IF EXISTS usage_records;
DROP TABLE IF EXISTS waf_nodes;
DROP FUNCTION IF EXISTS purge_expired_indicators(timestamptz);
DROP FUNCTION IF EXISTS node_intel_indicators(timestamptz);
DROP POLICY IF EXISTS threat_indicators_owner_delete ON threat_indicators;
DROP POLICY IF EXISTS threat_indicators_owner_read ON threat_indicators;
DROP POLICY IF EXISTS threat_indicators_feeds ON threat_indicators;
DROP POLICY IF EXISTS threat_indicators_org ON threat_indicators;
ALTER TABLE threat_indicators NO FORCE ROW LEVEL SECURITY;
ALTER TABLE threat_indicators DISABLE ROW LEVEL SECURITY;
DROP TRIGGER IF EXISTS threat_indicators_scope_guard ON threat_indicators;
DROP FUNCTION IF EXISTS threat_indicators_scope_guard();
DROP INDEX IF EXISTS threat_indicators_scope;
DELETE FROM threat_indicators a USING threat_indicators b WHERE a.source_id = b.source_id AND a.cidr = b.cidr AND a.id > b.id;
ALTER TABLE threat_indicators ADD PRIMARY KEY (source_id, cidr);
ALTER TABLE threat_indicators DROP COLUMN org_id;
DROP FUNCTION IF EXISTS node_generated_rules(uuid);
CREATE FUNCTION node_generated_rules()
RETURNS TABLE (version_id bigint, org_id uuid, site_name text, seclang_id integer, version integer, kind text, seclang text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
    SELECT DISTINCT ON (r.id) v.id, r.org_id, r.site_name, r.seclang_id, v.version, r.kind, v.seclang
    FROM rules r
    JOIN rule_versions v ON v.rule_id = r.id AND v.state = 'approved'
    JOIN sites s ON s.org_id = r.org_id AND s.name = r.site_name AND s.status = 'active' AND s.config IS NOT NULL
    ORDER BY r.id, v.version DESC
$$;
REVOKE ALL ON FUNCTION node_generated_rules() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION node_generated_rules() TO waf_api;
DROP FUNCTION IF EXISTS node_site_drafts();
DROP FUNCTION IF EXISTS node_site_configs();
CREATE FUNCTION node_site_configs() RETURNS TABLE (org_id uuid, name text, config jsonb)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
    SELECT org_id, name, config FROM sites WHERE config IS NOT NULL AND status = 'active' ORDER BY name
$$;
REVOKE ALL ON FUNCTION node_site_configs() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION node_site_configs() TO waf_api;
ALTER TABLE sites DROP COLUMN published_config, DROP COLUMN published_at;
DROP FUNCTION IF EXISTS platform_orgs();
DROP POLICY IF EXISTS bundle_publications_owner_read ON bundle_publications;
DROP POLICY IF EXISTS users_owner_platform_read ON users;
DROP TRIGGER IF EXISTS user_roles_platform_guard ON user_roles;
DROP FUNCTION IF EXISTS user_roles_platform_guard();
DELETE FROM user_roles WHERE role = 'platform';
ALTER TABLE user_roles DROP CONSTRAINT user_roles_role_check;
ALTER TABLE user_roles ADD CONSTRAINT user_roles_role_check CHECK (role IN ('admin', 'operator', 'analyst', 'viewer'));
DROP INDEX IF EXISTS organizations_one_provider;
ALTER TABLE organizations DROP COLUMN created_by;
ALTER TABLE organizations DROP CONSTRAINT organizations_status;
ALTER TABLE organizations DROP COLUMN provider;
