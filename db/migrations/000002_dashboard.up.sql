-- Phase 3: users, roles, sessions, hash-chained audit log, site configuration and publications.
-- Every tenant-owned table has org_id with RLS enabled and forced; org_id comes from the session only
-- (app.org_id set by the API per transaction). Role waf_api is created by deploy/postgres/init-roles.sh.

CREATE TABLE users (
    id                   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    org_id               uuid NOT NULL REFERENCES organizations(id),
    email                text NOT NULL CHECK (email = lower(email) AND email ~ '^[^@\s]+@[^@\s]+\.[^@\s]+$'),
    display_name         text NOT NULL DEFAULT '',
    password_hash        text NOT NULL,
    must_change_password boolean NOT NULL DEFAULT true,
    totp_secret_enc      bytea NULL,
    mfa_enabled          boolean NOT NULL DEFAULT false,
    totp_last_step       bigint NOT NULL DEFAULT 0, -- last accepted TOTP time step: a code is never accepted twice
    status               text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    failed_logins        integer NOT NULL DEFAULT 0,
    locked_until         timestamptz NULL,
    last_login_at        timestamptz NULL,
    created_at           timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, email)
);

CREATE TABLE user_roles (
    org_id  uuid NOT NULL REFERENCES organizations(id),
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role    text NOT NULL CHECK (role IN ('admin', 'operator', 'analyst', 'viewer')),
    PRIMARY KEY (user_id, role)
);

-- Session tokens are stored only as SHA-256 hashes.
CREATE TABLE sessions (
    token_hash  bytea PRIMARY KEY,
    org_id      uuid NOT NULL REFERENCES organizations(id),
    user_id     uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf_token  text NOT NULL,
    mfa_passed  boolean NOT NULL DEFAULT false,
    created_at  timestamptz NOT NULL DEFAULT now(),
    last_seen   timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL,
    revoked_at  timestamptz NULL,
    ip          inet NULL,
    user_agent  text NOT NULL DEFAULT ''
);
CREATE INDEX sessions_user ON sessions (user_id);

-- Append-only audit log, hash-chained per organization (doc 05 §3).
CREATE TABLE audit_log (
    id          bigserial PRIMARY KEY,
    org_id      uuid NOT NULL REFERENCES organizations(id),
    ts          timestamptz NOT NULL,
    actor_type  text NOT NULL,
    actor_id    uuid NULL,
    actor_email text NOT NULL DEFAULT '',
    action      text NOT NULL,
    object_type text NOT NULL DEFAULT '',
    object_id   text NOT NULL DEFAULT '',
    detail      jsonb NOT NULL DEFAULT '{}'::jsonb,
    ip          inet NULL,
    user_agent  text NOT NULL DEFAULT '',
    prev_hash   bytea NOT NULL,
    hash        bytea NOT NULL
);
CREATE INDEX audit_log_org_id ON audit_log (org_id, id);
-- One row per organization holding the chain head; locked to serialise appends.
CREATE TABLE audit_heads (
    org_id    uuid PRIMARY KEY REFERENCES organizations(id),
    last_hash bytea NOT NULL
);

-- Site configuration (dataplane/sitecfg.Site as JSON) and node-wide publications.
ALTER TABLE sites ADD COLUMN config jsonb NULL, ADD COLUMN updated_at timestamptz NULL, ADD COLUMN updated_by uuid NULL;
CREATE TABLE bundle_publications (
    id         bigserial PRIMARY KEY,
    org_id     uuid NOT NULL REFERENCES organizations(id),
    version    text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    created_by uuid NULL REFERENCES users(id),
    site_count integer NOT NULL,
    sites      jsonb NOT NULL
);

DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['users', 'user_roles', 'sessions', 'audit_log', 'audit_heads', 'bundle_publications'] LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format('CREATE POLICY %I ON %I USING (org_id = nullif(current_setting(''app.org_id'', true), '''')::uuid) '
                       'WITH CHECK (org_id = nullif(current_setting(''app.org_id'', true), '''')::uuid)', t || '_org_isolation', t);
    END LOOP;
END $$;

-- A publication carries every site of the node (Stage 1: one node). The API may read all site
-- configurations only through this definer function, never by bypassing RLS on its own role.
CREATE FUNCTION node_site_configs() RETURNS TABLE (org_id uuid, name text, config jsonb)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
    SELECT org_id, name, config FROM sites WHERE config IS NOT NULL AND status = 'active' ORDER BY name
$$;
REVOKE ALL ON FUNCTION node_site_configs() FROM PUBLIC;
-- FORCE ROW LEVEL SECURITY also binds the owner; this read-only policy lets the definer function
-- (owned by waf_migrator, used only by migrations) see every organization's sites.
CREATE POLICY sites_owner_node_read ON sites FOR SELECT TO waf_migrator USING (true);

GRANT USAGE ON SCHEMA public TO waf_api;
GRANT SELECT ON organizations TO waf_api;
GRANT SELECT, INSERT, UPDATE, DELETE ON sites, users, user_roles, sessions TO waf_api;
GRANT SELECT, INSERT ON audit_log, bundle_publications TO waf_api;
GRANT SELECT, INSERT, UPDATE ON audit_heads TO waf_api;
GRANT USAGE ON SEQUENCE audit_log_id_seq, bundle_publications_id_seq TO waf_api;
GRANT SELECT ON security_events TO waf_api;
GRANT EXECUTE ON FUNCTION node_site_configs() TO waf_api;
-- The ingestor's site lookup policy (000001) stays read-only; the API manages sites through RLS.
