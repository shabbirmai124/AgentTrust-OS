-- Execute with psql as the dedicated migration owner in a trusted database.
-- Reapplying converges grants and policies but never drops tables or existing records.
\set ON_ERROR_STOP on
BEGIN;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
SET LOCAL search_path = public, pg_catalog, pg_temp;
\ir schema.sql
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='agenttrust_app') THEN
        CREATE ROLE agenttrust_app NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB;
    ELSIF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='agenttrust_app'
        AND (rolsuper OR rolbypassrls OR rolcanlogin OR rolcreaterole OR rolcreatedb)) THEN
        RAISE EXCEPTION 'Existing agenttrust_app role has unsafe attributes';
    END IF;
END $$;
REVOKE ALL ON accounts, identities, ledger, queue FROM PUBLIC;
REVOKE CREATE ON SCHEMA public FROM agenttrust_app;
REVOKE ALL ON accounts, identities, ledger, queue FROM agenttrust_app;
GRANT USAGE ON SCHEMA public TO agenttrust_app;
GRANT SELECT, INSERT, UPDATE ON accounts, identities TO agenttrust_app;
GRANT SELECT, INSERT ON ledger TO agenttrust_app;
GRANT SELECT, INSERT, DELETE ON queue TO agenttrust_app;
DO $$
DECLARE t text;
BEGIN
 FOREACH t IN ARRAY ARRAY['accounts','identities','ledger','queue'] LOOP
  IF EXISTS (
      SELECT 1 FROM pg_catalog.pg_policies
      WHERE schemaname = 'public' AND tablename = t
        AND policyname NOT IN ('isolation', 'tenant_fence')
  ) THEN
    RAISE EXCEPTION 'Unexpected row security policy on public.%', t;
  END IF;
  EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
  EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
  EXECUTE format('DROP POLICY IF EXISTS isolation ON %I',t);
  EXECUTE format('DROP POLICY IF EXISTS tenant_fence ON %I',t);
  -- Keep tenant equality mandatory if another permissive grant is added later.
  EXECUTE format('CREATE POLICY tenant_fence ON %I AS RESTRICTIVE FOR ALL TO agenttrust_app USING (tenant=current_setting(''app.tenant'',true)) WITH CHECK (tenant=current_setting(''app.tenant'',true))', t);
  EXECUTE format('CREATE POLICY isolation ON %I TO agenttrust_app USING (tenant=current_setting(''app.tenant'',true)) WITH CHECK (tenant=current_setting(''app.tenant'',true))',t);
 END LOOP;
END $$;
COMMIT;
