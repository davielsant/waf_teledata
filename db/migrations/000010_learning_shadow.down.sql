-- Reverts 000010: the 000007 definition of node_generated_rules, then the new table and columns.
-- Versions still in shadow are retired first: without the mode they would be enforced.
DROP FUNCTION node_generated_rules(uuid);
CREATE FUNCTION node_generated_rules(publishing uuid)
RETURNS TABLE (version_id bigint, org_id uuid, site_name text, seclang_id integer, version integer, kind text, seclang text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = public AS $$
#variable_conflict use_column
BEGIN
    PERFORM set_config('waf.definer', 'platform', true); -- every organization's last publication
    RETURN QUERY
    SELECT DISTINCT ON (r.id) v.id, r.org_id, r.site_name, r.seclang_id, v.version, r.kind, v.seclang
    FROM rules r
    JOIN organizations o ON o.id = r.org_id AND o.status = 'active'
    JOIN rule_versions v ON v.rule_id = r.id AND v.state = 'approved'
    JOIN sites s ON s.org_id = r.org_id AND s.name = r.site_name AND s.published_config IS NOT NULL
    WHERE r.org_id = publishing
       OR v.created_at <= (SELECT max(b.created_at) FROM bundle_publications b WHERE b.org_id = r.org_id)
    ORDER BY r.id, v.version DESC;
    PERFORM set_config('waf.definer', '', true);
END $$;
REVOKE ALL ON FUNCTION node_generated_rules(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION node_generated_rules(uuid) TO waf_api;

REVOKE SELECT (org_id, min_sources, min_values, max_flagged_pct) ON learning_settings FROM waf_learning;
DROP TABLE learning_site_thresholds;
ALTER TABLE learning_settings
    DROP COLUMN shadow_stage, DROP COLUMN exclusion_watch_sources,
    DROP COLUMN min_sources, DROP COLUMN min_values, DROP COLUMN max_flagged_pct;

ALTER TABLE rule_versions NO FORCE ROW LEVEL SECURITY;
UPDATE rule_versions SET state = 'retired', retired_at = now(), retire_reason = 'migration 000010 reverted while in shadow'
    WHERE mode = 'shadow' AND state = 'approved';
ALTER TABLE rule_versions FORCE ROW LEVEL SECURITY;
REVOKE UPDATE (mode, enforced_at, promoted_by) ON rule_versions FROM waf_api;
ALTER TABLE rule_versions DROP CONSTRAINT rule_versions_enforced,
    DROP COLUMN mode, DROP COLUMN enforced_at, DROP COLUMN promoted_by;
