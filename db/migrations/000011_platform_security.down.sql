-- Reverts 000011. Users whose only second factor was a security key enrol TOTP again at their next
-- sign-in (their password is still required); row security is lifted only for that statement.
ALTER TABLE users NO FORCE ROW LEVEL SECURITY;
UPDATE users SET mfa_enabled = false WHERE mfa_enabled AND totp_secret_enc IS NULL; -- only key-enrolled users
ALTER TABLE users FORCE ROW LEVEL SECURITY;
ALTER TABLE sessions DROP COLUMN webauthn_challenge;
DROP TABLE webauthn_credentials;
DROP TABLE login_throttle;
