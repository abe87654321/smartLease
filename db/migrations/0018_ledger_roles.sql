-- +goose Up
-- Audit M6: separate the migration/owner role from the application role.
-- lease_app is a NOLOGIN group role with broad DML on business tables but only
-- SELECT + INSERT on ledger_entries (no UPDATE/DELETE/TRUNCATE, no ownership,
-- no trigger DDL). Production creates a login role granted lease_app for the
-- API/worker DATABASE_URL while migrations keep running as the owner role.
-- +goose StatementBegin
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'lease_app') THEN
        CREATE ROLE lease_app NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;
END
$$;
-- +goose StatementEnd

GRANT USAGE ON SCHEMA public TO lease_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO lease_app;
REVOKE ALL ON TABLE ledger_entries FROM lease_app;
REVOKE ALL ON TABLE ledger_entries FROM PUBLIC;
GRANT SELECT, INSERT ON TABLE ledger_entries TO lease_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO lease_app;

-- +goose Down
ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE SELECT, INSERT, UPDATE, DELETE ON TABLES FROM lease_app;
REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA public FROM lease_app;
REVOKE ALL PRIVILEGES ON SCHEMA public FROM lease_app;
DROP ROLE IF EXISTS lease_app;
