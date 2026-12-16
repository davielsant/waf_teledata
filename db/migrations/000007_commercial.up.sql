-- Phase 9: commercial readiness (ADR-0015): provider organization and platform role, per-organization
-- publication and threat intelligence, nodes, usage metering.

-- 1. Provider organization and platform role -------------------------------------------------------
ALTER TABLE organizations ADD COLUMN provider boolean NOT NULL DEFAULT false;
ALTER TABLE organizations ADD CONSTRAINT organizations_status CHECK (status IN ('active', 'suspended'));
ALTER TABLE organizations ADD COLUMN created_by uuid NULL;
CREATE UNIQUE INDEX organizations_one_provider ON organizations (provider) WHERE provider;
UPDATE organizations SET provider = true WHERE id = '00000000-0000-0000-0000-000000000001';

ALTER TABLE user_roles DROP CONSTRAINT user_roles_role_check;
ALTER TABLE user_roles ADD CONSTRAINT user_roles_role_check CHECK (role IN ('admin', 'operator', 'analyst', 'viewer', 'platform'));
-- The platform role exists only in the provider organization, whatever the application does.
CREATE FUNCTION user_roles_platform_guard() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
BEGIN
    IF NEW.role = 'platform' AND NOT EXISTS (SELECT 1 FROM organizations WHERE id = NEW.org_id AND provider) THEN
        RAISE EXCEPTION 'the platform role exists only in the provider organization' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER user_roles_platform_guard BEFORE INSERT OR UPDATE ON user_roles FOR EACH ROW EXECUTE FUNCTION user_roles_platform_guard();

GRANT INSERT ON organizations TO waf_api;
GRANT UPDATE (status) ON organizations TO waf_api;

-- Organization overview for the platform: metadata and counts only, never tenant content.
-- Owner read policies apply only inside the definer functions below (they set waf.definer for their own
-- duration), so the schema owner stays isolated by organization everywhere else.
CREATE POLICY users_owner_platform_read ON users FOR SELECT TO waf_migrator USING (current_setting('waf.definer', true) = 'platform');
CREATE POLICY bundle_publications_owner_read ON bundle_publications FOR SELECT TO waf_migrator USING (current_setting('waf.definer', true) = 'platform');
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

-- 2. Per-organization publication (L-030) --------------------------------------------------------
-- What each organization last published; a publication by X refreshes only X's sites.
ALTER TABLE sites ADD COLUMN published_config jsonb NULL, ADD COLUMN published_at timestamptz NULL;
UPDATE sites SET published_config = config, published_at = now() WHERE config IS NOT NULL;

DROP FUNCTION node_site_configs();
CREATE FUNCTION node_site_configs() RETURNS TABLE (org_id uuid, name text, config jsonb)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
    SELECT s.org_id, s.name, s.published_config FROM sites s JOIN organizations o ON o.id = s.org_id AND o.status = 'active'
    WHERE s.published_config IS NOT NULL ORDER BY s.name
$$;
REVOKE ALL ON FUNCTION node_site_configs() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION node_site_configs() TO waf_api;
-- Saved configurations of every organization: only for node-wide validation (hostname uniqueness).
CREATE FUNCTION node_site_drafts() RETURNS TABLE (org_id uuid, name text, config jsonb)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
    SELECT org_id, name, coalesce(config, published_config) FROM sites WHERE coalesce(config, published_config) IS NOT NULL ORDER BY name
$$;
REVOKE ALL ON FUNCTION node_site_drafts() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION node_site_drafts() TO waf_api;
GRANT UPDATE (published_config, published_at) ON sites TO waf_api;

-- Generated rules take effect when their organization publishes: versions approved after its last
-- publication wait (the publishing organization's own versions are current).
DROP FUNCTION node_generated_rules();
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

-- 3. Per-organization threat intelligence (L-032, L-045) -----------------------------------------
ALTER TABLE threat_indicators ADD COLUMN org_id uuid NULL REFERENCES organizations(id);
-- Manual entries and automatic blocks so far belonged to the only organization (Stage 1).
UPDATE threat_indicators i SET org_id = '00000000-0000-0000-0000-000000000001'
FROM intel_sources s WHERE s.id = i.source_id AND s.name IN ('manual', 'manual-allow', 'auto-response');
ALTER TABLE threat_indicators DROP CONSTRAINT threat_indicators_pkey;
CREATE UNIQUE INDEX threat_indicators_scope ON threat_indicators (source_id, cidr, (coalesce(org_id, '00000000-0000-0000-0000-000000000000'::uuid)));
-- Organization entries come from the manual and automatic sources only; feeds stay global.
CREATE FUNCTION threat_indicators_scope_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF (NEW.org_id IS NULL) <> NOT EXISTS (SELECT 1 FROM intel_sources s WHERE s.id = NEW.source_id AND s.name IN ('manual', 'manual-allow', 'auto-response')) THEN
        RAISE EXCEPTION 'manual and automatic entries belong to an organization; feed entries to none' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER threat_indicators_scope_guard BEFORE INSERT OR UPDATE ON threat_indicators FOR EACH ROW EXECUTE FUNCTION threat_indicators_scope_guard();

ALTER TABLE threat_indicators ENABLE ROW LEVEL SECURITY;
ALTER TABLE threat_indicators FORCE ROW LEVEL SECURITY;
-- Organizations see the global feeds and their own entries, and write only their own.
CREATE POLICY threat_indicators_org ON threat_indicators
    USING (org_id IS NULL OR org_id = nullif(current_setting('app.org_id', true), '')::uuid)
    WITH CHECK (org_id = nullif(current_setting('app.org_id', true), '')::uuid);
-- The feed worker maintains global rows only.
CREATE POLICY threat_indicators_feeds ON threat_indicators TO waf_intel USING (org_id IS NULL) WITH CHECK (org_id IS NULL);
CREATE POLICY threat_indicators_owner_read ON threat_indicators FOR SELECT TO waf_migrator USING (current_setting('waf.definer', true) = 'platform');
CREATE POLICY threat_indicators_owner_delete ON threat_indicators FOR DELETE TO waf_migrator USING (current_setting('waf.definer', true) = 'platform');

-- The snapshot carries every organization's entries (each scoped in the data plane).
CREATE FUNCTION node_intel_indicators(at timestamptz)
RETURNS TABLE (cidr text, source text, kind text, reliability float8, expires_at timestamptz, org_id uuid)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = public AS $$
#variable_conflict use_column
BEGIN
    PERFORM set_config('waf.definer', 'platform', true);
    RETURN QUERY
    SELECT i.cidr::text, s.name, s.kind, s.reliability::float8, i.expires_at, i.org_id
    FROM threat_indicators i JOIN intel_sources s ON s.id = i.source_id
    LEFT JOIN organizations o ON o.id = i.org_id
    WHERE s.enabled AND i.expires_at > at AND (i.org_id IS NULL OR o.status = 'active');
    PERFORM set_config('waf.definer', '', true);
END $$;
REVOKE ALL ON FUNCTION node_intel_indicators(timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION node_intel_indicators(timestamptz) TO waf_api;
CREATE FUNCTION purge_expired_indicators(before timestamptz) RETURNS bigint
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = public AS $$
#variable_conflict use_column
DECLARE n bigint;
BEGIN
    PERFORM set_config('waf.definer', 'platform', true);
    WITH d AS (DELETE FROM threat_indicators WHERE expires_at < before RETURNING 1) SELECT count(*) INTO n FROM d;
    PERFORM set_config('waf.definer', '', true);
    RETURN n;
END $$;
REVOKE ALL ON FUNCTION purge_expired_indicators(timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION purge_expired_indicators(timestamptz) TO waf_intel;

-- 4. Nodes ---------------------------------------------------------------------------------------
-- Data-plane nodes belong to the provider (not tenant data). Tokens are stored as SHA-256 only.
CREATE TABLE waf_nodes (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    name         text NOT NULL UNIQUE CHECK (name ~ '^[a-z0-9][a-z0-9-]{1,62}$'),
    token_sha256 bytea NOT NULL UNIQUE,
    created_at   timestamptz NOT NULL DEFAULT now(),
    created_by   uuid NULL REFERENCES users(id),
    disabled_at  timestamptz NULL,
    last_seen_at timestamptz NULL,
    reported     jsonb NOT NULL DEFAULT '{}'::jsonb
);
GRANT SELECT, INSERT ON waf_nodes TO waf_api;
GRANT UPDATE (disabled_at, last_seen_at, reported) ON waf_nodes TO waf_api;

-- 5. Usage metering (L-023) ----------------------------------------------------------------------
-- One record per site, node and minute, written by the proxy to the spool. The record id makes
-- ingestion idempotent (a re-read spool file never counts twice).
CREATE TABLE usage_records (
    record_id text PRIMARY KEY CHECK (record_id ~ '^[0-9a-f]{24}$'),
    org_id    uuid NOT NULL REFERENCES organizations(id),
    site_name text NOT NULL,
    ts        timestamptz NOT NULL,
    requests  bigint NOT NULL CHECK (requests >= 0)
);
CREATE INDEX usage_records_org_ts ON usage_records (org_id, ts);
ALTER TABLE usage_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE usage_records FORCE ROW LEVEL SECURITY;
CREATE POLICY usage_records_org_isolation ON usage_records
    USING (org_id = nullif(current_setting('app.org_id', true), '')::uuid)
    WITH CHECK (org_id = nullif(current_setting('app.org_id', true), '')::uuid);
CREATE POLICY usage_records_owner_read ON usage_records FOR SELECT TO waf_migrator USING (current_setting('waf.definer', true) = 'platform');
CREATE POLICY security_events_owner_read ON security_events FOR SELECT TO waf_migrator USING (current_setting('waf.definer', true) = 'platform');
GRANT SELECT, INSERT ON usage_records TO waf_ingestor;
GRANT SELECT ON usage_records TO waf_api;
-- Usage of every organization for the platform: totals only.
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
