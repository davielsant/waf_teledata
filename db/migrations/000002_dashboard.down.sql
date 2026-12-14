DROP FUNCTION IF EXISTS node_site_configs();
DROP POLICY IF EXISTS sites_owner_node_read ON sites;
DROP TABLE IF EXISTS bundle_publications;
ALTER TABLE sites DROP COLUMN IF EXISTS config, DROP COLUMN IF EXISTS updated_at, DROP COLUMN IF EXISTS updated_by;
DROP TABLE IF EXISTS audit_heads;
DROP TABLE IF EXISTS audit_log;
DROP TABLE IF EXISTS sessions;
DROP TABLE IF EXISTS user_roles;
DROP TABLE IF EXISTS users;
