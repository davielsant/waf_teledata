-- Shadow stage, exclusion monitoring and per-site thresholds for generated rules (ADR-0019; L-038,
-- L-040, L-041, L-042).

-- 1. A rule version is shadowed (patch logged, exclusion not loaded) until a person promotes it.
-- Versions that existed before this migration were enforced when approved.
ALTER TABLE rule_versions
    ADD COLUMN mode        text        NOT NULL DEFAULT 'enforce' CHECK (mode IN ('shadow', 'enforce')),
    ADD COLUMN enforced_at timestamptz NULL,
    ADD COLUMN promoted_by uuid        NULL REFERENCES users(id);
-- Row security is forced on the table, also for its owner: lifted only for this one statement.
ALTER TABLE rule_versions NO FORCE ROW LEVEL SECURITY;
UPDATE rule_versions SET enforced_at = created_at;
ALTER TABLE rule_versions FORCE ROW LEVEL SECURITY;
ALTER TABLE rule_versions ADD CONSTRAINT rule_versions_enforced CHECK ((mode = 'enforce') = (enforced_at IS NOT NULL)),
    ALTER COLUMN mode DROP DEFAULT;
GRANT UPDATE (mode, enforced_at, promoted_by) ON rule_versions TO waf_api;

-- 2. Organization settings: shadow stage, exclusion watch, exclusion thresholds (defaults as before).
ALTER TABLE learning_settings
    ADD COLUMN shadow_stage            boolean  NOT NULL DEFAULT true,
    -- Distinct sources sending attack-like requests at an enforced exclusion's target that retire it
    -- automatically (0 = never).
    ADD COLUMN exclusion_watch_sources integer  NOT NULL DEFAULT 3 CHECK (exclusion_watch_sources BETWEEN 0 AND 1000),
    ADD COLUMN min_sources             integer  NOT NULL DEFAULT 5 CHECK (min_sources BETWEEN 1 AND 1000),
    ADD COLUMN min_values              integer  NOT NULL DEFAULT 3 CHECK (min_values BETWEEN 1 AND 1000),
    ADD COLUMN max_flagged_pct         smallint NOT NULL DEFAULT 10 CHECK (max_flagged_pct BETWEEN 1 AND 100);

-- 3. Per-site overrides of the exclusion thresholds (NULL keeps the organization's value).
CREATE TABLE learning_site_thresholds (
    org_id          uuid     NOT NULL REFERENCES organizations(id),
    site_name       text     NOT NULL,
    min_sources     integer  NULL CHECK (min_sources BETWEEN 1 AND 1000),
    min_values      integer  NULL CHECK (min_values BETWEEN 1 AND 1000),
    max_flagged_pct smallint NULL CHECK (max_flagged_pct BETWEEN 1 AND 100),
    updated_at      timestamptz NOT NULL DEFAULT now(),
    updated_by      uuid     NULL REFERENCES users(id),
    PRIMARY KEY (org_id, site_name)
);
ALTER TABLE learning_site_thresholds ENABLE ROW LEVEL SECURITY;
ALTER TABLE learning_site_thresholds FORCE ROW LEVEL SECURITY;
CREATE POLICY learning_site_thresholds_org_isolation ON learning_site_thresholds
    USING (org_id = nullif(current_setting('app.org_id', true), '')::uuid)
    WITH CHECK (org_id = nullif(current_setting('app.org_id', true), '')::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON learning_site_thresholds TO waf_api;
GRANT SELECT ON learning_site_thresholds TO waf_learning;
GRANT SELECT (org_id, min_sources, min_values, max_flagged_pct) ON learning_settings TO waf_learning;

-- 4. Publication ships the mode with each effective version.
DROP FUNCTION node_generated_rules(uuid);
CREATE FUNCTION node_generated_rules(publishing uuid)
RETURNS TABLE (version_id bigint, org_id uuid, site_name text, seclang_id integer, version integer, kind text, seclang text, mode text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = public AS $$
#variable_conflict use_column
BEGIN
    PERFORM set_config('waf.definer', 'platform', true); -- every organization's last publication
    RETURN QUERY
    SELECT DISTINCT ON (r.id) v.id, r.org_id, r.site_name, r.seclang_id, v.version, r.kind, v.seclang, v.mode
    FROM rules r
    JOIN organizations o ON o.id = r.org_id AND o.status = 'active'
    JOIN rule_versions v ON v.rule_id = r.id AND v.state = 'approved'
    JOIN sites s ON s.org_id = r.org_id AND s.name = r.site_name AND s.published_config IS NOT NULL
    WHERE r.org_id = publishing
       OR greatest(v.created_at, coalesce(v.enforced_at, v.created_at)) <= (SELECT max(b.created_at) FROM bundle_publications b WHERE b.org_id = r.org_id)
    ORDER BY r.id, v.version DESC;
    PERFORM set_config('waf.definer', '', true);
END $$;
REVOKE ALL ON FUNCTION node_generated_rules(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION node_generated_rules(uuid) TO waf_api;
