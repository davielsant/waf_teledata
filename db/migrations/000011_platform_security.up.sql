-- Platform security (ADR-0020; L-028, L-029).

-- 1. Login attempts per client address in one-minute buckets, shared by every API instance. Not
-- tenant data: attempts are counted before an organization is known.
CREATE TABLE login_throttle (
    client       text        NOT NULL CHECK (length(client) <= 64),
    window_start timestamptz NOT NULL,
    attempts     integer     NOT NULL CHECK (attempts > 0),
    PRIMARY KEY (client, window_start)
);
CREATE INDEX login_throttle_window ON login_throttle (window_start);
GRANT SELECT, INSERT, UPDATE, DELETE ON login_throttle TO waf_api;

-- 2. WebAuthn security keys and passkeys as second factors.
CREATE TABLE webauthn_credentials (
    id            bigserial   PRIMARY KEY,
    org_id        uuid        NOT NULL REFERENCES organizations(id),
    user_id       uuid        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    credential_id bytea       NOT NULL UNIQUE CHECK (length(credential_id) BETWEEN 16 AND 1023),
    public_key    bytea       NOT NULL CHECK (length(public_key) <= 2048),
    attestation   text        NOT NULL DEFAULT '',
    aaguid        bytea       NULL,
    sign_count    bigint      NOT NULL DEFAULT 0 CHECK (sign_count >= 0),
    transports    text[]      NOT NULL DEFAULT '{}',
    flags         jsonb       NOT NULL DEFAULT '{}'::jsonb,
    name          text        NOT NULL CHECK (length(name) BETWEEN 1 AND 64),
    created_at    timestamptz NOT NULL DEFAULT now(),
    last_used_at  timestamptz NULL
);
CREATE INDEX webauthn_credentials_user ON webauthn_credentials (user_id);
ALTER TABLE webauthn_credentials ENABLE ROW LEVEL SECURITY;
ALTER TABLE webauthn_credentials FORCE ROW LEVEL SECURITY;
CREATE POLICY webauthn_credentials_org_isolation ON webauthn_credentials
    USING (org_id = nullif(current_setting('app.org_id', true), '')::uuid)
    WITH CHECK (org_id = nullif(current_setting('app.org_id', true), '')::uuid);
GRANT SELECT, INSERT, UPDATE, DELETE ON webauthn_credentials TO waf_api;
GRANT USAGE ON SEQUENCE webauthn_credentials_id_seq TO waf_api;

-- The ceremony in progress for this session (challenge and allowed credentials), cleared on use.
ALTER TABLE sessions ADD COLUMN webauthn_challenge jsonb NULL;
