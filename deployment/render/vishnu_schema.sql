-- Explicit DBA migration only; do not run as part of application startup.
-- Provision independent restricted reader and ingestion identities separately.
-- No existing relay/customer tables are copied or changed.
BEGIN;
CREATE SCHEMA IF NOT EXISTS vishnu;
CREATE TABLE IF NOT EXISTS vishnu.source_snapshots (
    tenant TEXT NOT NULL CHECK (tenant ~ '^[A-Za-z0-9_-]{1,64}$'),
    snapshot_id BIGINT GENERATED ALWAYS AS IDENTITY,
    scope TEXT NOT NULL CHECK (scope='synthetic_fixture_only'),
    observed_at DOUBLE PRECISION NOT NULL CHECK (observed_at>0 AND observed_at<'Infinity'::float8),
    feed_json JSONB NOT NULL CHECK (jsonb_typeof(feed_json)='object' AND octet_length(feed_json::text)<=131072),
    PRIMARY KEY (tenant,snapshot_id)
);
CREATE INDEX IF NOT EXISTS vishnu_snapshots_recent ON vishnu.source_snapshots(tenant,scope,observed_at DESC);
ALTER TABLE vishnu.source_snapshots ENABLE ROW LEVEL SECURITY;
ALTER TABLE vishnu.source_snapshots FORCE ROW LEVEL SECURITY;
REVOKE ALL ON SCHEMA vishnu FROM PUBLIC;
REVOKE ALL ON vishnu.source_snapshots FROM PUBLIC;
DROP POLICY IF EXISTS tenant_read ON vishnu.source_snapshots;
CREATE POLICY tenant_read ON vishnu.source_snapshots FOR SELECT
    USING (session_user::text = 'vishnu_r_' || left(encode(sha256(convert_to(tenant,'UTF8')),'hex'),48));
COMMIT;
-- DBA must grant USAGE on schema and SELECT on table to distinct LOGIN
-- roles for authorized tenants, named by tenant_role(tenant) in Python.
-- Roles must be NOSUPERUSER, NOBYPASSRLS, NOCREATEROLE, NOINHERIT,
-- NOREPLICATION, non-owners and not members of privileged roles.
-- session_user binds RLS to the login, not a mutable tenant variable.
-- The trusted ingestion principal is separate; source provenance is not
-- conferred by inserting a JSON object. No ingestion role is granted here.
