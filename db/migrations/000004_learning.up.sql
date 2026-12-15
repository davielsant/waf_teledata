-- Phase 6: continuous learning (ADR-0007, ADR-0013). The waf_learning role is created by
-- deploy/postgres/init-roles.sh (new installs) or deploy/scripts/upgrade-roles.sh (upgrades).

CREATE TABLE learning_settings (
    org_id                uuid PRIMARY KEY REFERENCES organizations(id),
    required_approvals    smallint NOT NULL DEFAULT 1 CHECK (required_approvals IN (1, 2)),
    -- Operator false-positive reports that retire a deployed virtual patch (0 = never automatically).
    auto_rollback_reports integer NOT NULL DEFAULT 3 CHECK (auto_rollback_reports BETWEEN 0 AND 1000),
    updated_at            timestamptz NOT NULL DEFAULT now(),
    updated_by            uuid NULL REFERENCES users(id)
);

CREATE TABLE learning_jobs (
    id           bigserial PRIMARY KEY,
    org_id       uuid NOT NULL REFERENCES organizations(id),
    kind         text NOT NULL CHECK (kind IN ('scheduled', 'manual')),
    state        text NOT NULL DEFAULT 'queued' CHECK (state IN ('queued', 'running', 'done', 'failed')),
    requested_by uuid NULL REFERENCES users(id),
    created_at   timestamptz NOT NULL DEFAULT now(),
    started_at   timestamptz NULL,
    finished_at  timestamptz NULL,
    error        text NULL,
    summary      jsonb NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX learning_jobs_queue ON learning_jobs (state, created_at);

-- Generated rule IDs (rules/README.md). Never reused, never cycled.
CREATE SEQUENCE generated_rule_id_seq MINVALUE 1100000 MAXVALUE 1199999 START 1100000 NO CYCLE;

CREATE TABLE candidate_rules (
    id             bigserial PRIMARY KEY,
    org_id         uuid NOT NULL REFERENCES organizations(id),
    job_id         bigint NOT NULL REFERENCES learning_jobs(id),
    site_name      text NOT NULL,
    kind           text NOT NULL CHECK (kind IN ('exclusion', 'virtual-patch')),
    fingerprint    text NOT NULL CHECK (fingerprint ~ '^[0-9a-f]{64}$'),
    seclang_sha256 text NOT NULL CHECK (seclang_sha256 ~ '^[0-9a-f]{64}$'),
    seclang_id     integer NOT NULL CHECK (seclang_id BETWEEN 1100000 AND 1199999),
    seclang        text NOT NULL CHECK (length(seclang) <= 4000),
    title          text NOT NULL,
    rationale      text NOT NULL,
    evidence       jsonb NOT NULL,
    metrics        jsonb NOT NULL DEFAULT '{}'::jsonb,
    inputs_sha256  text NOT NULL DEFAULT '',
    confidence     numeric(3,2) NOT NULL CHECK (confidence BETWEEN 0 AND 1),
    fp_risk        text NOT NULL,
    lint_errors    text[] NOT NULL DEFAULT '{}',
    -- proposed: offered for review; failed: lint or replay failed (never offered); superseded: a
    -- newer SecLang for the same fingerprint exists; approved / rejected: decided by people.
    state          text NOT NULL DEFAULT 'proposed' CHECK (state IN ('proposed', 'failed', 'superseded', 'approved', 'rejected')),
    created_at     timestamptz NOT NULL DEFAULT now(),
    updated_at     timestamptz NOT NULL DEFAULT now(),
    decided_at     timestamptz NULL,
    UNIQUE (org_id, fingerprint, seclang_sha256)
);
CREATE INDEX candidate_rules_state ON candidate_rules (org_id, state, id DESC);

CREATE TABLE candidate_rule_tests (
    id            bigserial PRIMARY KEY,
    org_id        uuid NOT NULL REFERENCES organizations(id),
    candidate_id  bigint NOT NULL REFERENCES candidate_rules(id) ON DELETE CASCADE,
    kind          text NOT NULL CHECK (kind IN ('cluster', 'legit', 'attack')),
    input_ref     text NOT NULL,
    request       text NOT NULL CHECK (length(request) <= 2200),
    expected      text NOT NULL,
    before_result text NOT NULL,
    after_result  text NOT NULL,
    passed        boolean NOT NULL
);
CREATE INDEX candidate_rule_tests_candidate ON candidate_rule_tests (candidate_id);

-- The rule catalogue: one rule per site and fingerprint; versions are immutable except retirement.
CREATE TABLE rules (
    id          bigserial PRIMARY KEY,
    org_id      uuid NOT NULL REFERENCES organizations(id),
    site_name   text NOT NULL,
    fingerprint text NOT NULL,
    seclang_id  integer NOT NULL UNIQUE CHECK (seclang_id BETWEEN 1100000 AND 1199999),
    kind        text NOT NULL CHECK (kind IN ('exclusion', 'virtual-patch')),
    title       text NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, fingerprint)
);

CREATE TABLE rule_versions (
    id            bigserial PRIMARY KEY,
    org_id        uuid NOT NULL REFERENCES organizations(id),
    rule_id       bigint NOT NULL REFERENCES rules(id),
    version       integer NOT NULL CHECK (version >= 1),
    seclang       text NOT NULL,
    author_kind   text NOT NULL CHECK (author_kind IN ('human', 'learning')),
    candidate_id  bigint NULL REFERENCES candidate_rules(id),
    approved_by   uuid[] NOT NULL CHECK (cardinality(approved_by) >= 1),
    state         text NOT NULL DEFAULT 'approved' CHECK (state IN ('approved', 'retired')),
    created_at    timestamptz NOT NULL DEFAULT now(),
    retired_at    timestamptz NULL,
    retired_by    uuid NULL REFERENCES users(id),  -- NULL with a retire_reason: automatic rollback
    retire_reason text NULL,
    UNIQUE (rule_id, version)
);

CREATE TABLE rule_deployments (
    id              bigserial PRIMARY KEY,
    org_id          uuid NOT NULL REFERENCES organizations(id),
    rule_version_id bigint NOT NULL REFERENCES rule_versions(id),
    bundle_version  text NOT NULL,
    deployed_at     timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX rule_deployments_version ON rule_deployments (rule_version_id, id DESC);

CREATE TABLE approvals (
    id          bigserial PRIMARY KEY,
    org_id      uuid NOT NULL REFERENCES organizations(id),
    object_type text NOT NULL CHECK (object_type = 'candidate_rule'),
    object_id   bigint NOT NULL,
    decided_by  uuid NOT NULL REFERENCES users(id),
    decision    text NOT NULL CHECK (decision IN ('approve', 'reject')),
    reason      text NOT NULL,
    decided_at  timestamptz NOT NULL DEFAULT now(),
    UNIQUE (object_type, object_id, decided_by)  -- one person counts once (two-person rule)
);

CREATE TABLE false_positive_reports (
    id          bigserial PRIMARY KEY,
    org_id      uuid NOT NULL REFERENCES organizations(id),
    event_id    text NOT NULL,
    event_ts    timestamptz NOT NULL,
    site_name   text NOT NULL,
    rule_ids    integer[] NOT NULL,
    reported_by uuid NOT NULL REFERENCES users(id),
    notes       text NOT NULL DEFAULT '',
    created_at  timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, event_id, reported_by)
);
CREATE INDEX false_positive_reports_rules ON false_positive_reports USING gin (rule_ids);

DO $$
DECLARE t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['learning_settings', 'learning_jobs', 'candidate_rules', 'candidate_rule_tests', 'rules',
                             'rule_versions', 'rule_deployments', 'approvals', 'false_positive_reports'] LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format('CREATE POLICY %I ON %I USING (org_id = nullif(current_setting(''app.org_id'', true), '''')::uuid) '
                       'WITH CHECK (org_id = nullif(current_setting(''app.org_id'', true), '''')::uuid)', t || '_org_isolation', t);
    END LOOP;
END $$;

-- The learning role may only propose (ADR-0007): it can never mark a candidate approved or rejected,
-- nor touch a candidate (or its tests) that people have decided.
CREATE FUNCTION candidate_rules_learning_guard() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF current_user = 'waf_learning' THEN
        IF NEW.state NOT IN ('proposed', 'failed', 'superseded') THEN
            RAISE EXCEPTION 'the learning engine cannot set candidate state %', NEW.state USING ERRCODE = '42501';
        END IF;
        IF TG_OP = 'UPDATE' AND OLD.state IN ('approved', 'rejected') THEN
            RAISE EXCEPTION 'candidate % was decided by people', OLD.id USING ERRCODE = '42501';
        END IF;
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER candidate_rules_learning_guard BEFORE INSERT OR UPDATE ON candidate_rules
    FOR EACH ROW EXECUTE FUNCTION candidate_rules_learning_guard();

CREATE FUNCTION candidate_rule_tests_learning_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE st text;
BEGIN
    IF current_user = 'waf_learning' THEN
        SELECT state INTO st FROM candidate_rules WHERE id = COALESCE(NEW.candidate_id, OLD.candidate_id);
        IF st IN ('approved', 'rejected') THEN
            RAISE EXCEPTION 'tests of a decided candidate cannot change' USING ERRCODE = '42501';
        END IF;
    END IF;
    RETURN COALESCE(NEW, OLD);
END $$;
CREATE TRIGGER candidate_rule_tests_learning_guard BEFORE INSERT OR UPDATE OR DELETE ON candidate_rule_tests
    FOR EACH ROW EXECUTE FUNCTION candidate_rule_tests_learning_guard();

-- A publication carries every site of the node, so it reads the effective version of every
-- generated rule (the highest version not retired) through this definer function, like
-- node_site_configs(). Deployments are recorded the same way.
CREATE POLICY rules_owner_node_read ON rules FOR SELECT TO waf_migrator USING (true);
CREATE POLICY rule_versions_owner_node_read ON rule_versions FOR SELECT TO waf_migrator USING (true);
CREATE POLICY rule_deployments_owner_node_write ON rule_deployments FOR INSERT TO waf_migrator WITH CHECK (true);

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

CREATE FUNCTION note_rule_deployments(bundle text, version_ids bigint[]) RETURNS void
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path = public AS $$
    INSERT INTO rule_deployments (org_id, rule_version_id, bundle_version)
    SELECT org_id, id, bundle FROM rule_versions WHERE id = ANY(version_ids)
$$;
REVOKE ALL ON FUNCTION note_rule_deployments(text, bigint[]) FROM PUBLIC;

-- API: decisions, versions, rollback, reports, settings. It never rewrites what was tested.
GRANT SELECT, INSERT, UPDATE ON learning_settings TO waf_api;
GRANT SELECT, INSERT ON learning_jobs TO waf_api;
GRANT USAGE ON SEQUENCE learning_jobs_id_seq TO waf_api;
GRANT SELECT ON candidate_rules, candidate_rule_tests TO waf_api;
GRANT UPDATE (state, decided_at, updated_at) ON candidate_rules TO waf_api;
GRANT SELECT, INSERT ON rules, rule_versions, approvals, false_positive_reports TO waf_api;
GRANT UPDATE (state, retired_at, retired_by, retire_reason) ON rule_versions TO waf_api;
GRANT SELECT ON rule_deployments TO waf_api;
GRANT USAGE ON SEQUENCE rules_id_seq, rule_versions_id_seq, approvals_id_seq, false_positive_reports_id_seq TO waf_api;
GRANT EXECUTE ON FUNCTION node_generated_rules(), note_rule_deployments(text, bigint[]) TO waf_api;

-- Learning engine (ADR-0007): reads events and the catalogue, writes only jobs and candidates.
GRANT USAGE ON SCHEMA public TO waf_learning;
GRANT SELECT ON organizations TO waf_learning;
GRANT SELECT (org_id, name, status, config) ON sites TO waf_learning;
GRANT SELECT ON security_events, false_positive_reports TO waf_learning;
GRANT SELECT (org_id, site_name, fingerprint, seclang_id) ON rules TO waf_learning;
GRANT SELECT, INSERT ON learning_jobs TO waf_learning;
GRANT UPDATE (state, started_at, finished_at, error, summary) ON learning_jobs TO waf_learning;
GRANT SELECT, INSERT ON candidate_rules TO waf_learning;
GRANT UPDATE (job_id, title, rationale, evidence, metrics, inputs_sha256, confidence, fp_risk, lint_errors, state, updated_at)
    ON candidate_rules TO waf_learning;
GRANT SELECT, INSERT, DELETE ON candidate_rule_tests TO waf_learning;
GRANT USAGE ON SEQUENCE learning_jobs_id_seq, candidate_rules_id_seq, candidate_rule_tests_id_seq, generated_rule_id_seq TO waf_learning;
