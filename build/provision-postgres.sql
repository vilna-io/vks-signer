-- Local fixture database setup, after development-logins.sql.
-- Production infrastructure chooses its own database owner and LOGIN names.
ALTER SCHEMA public OWNER TO signer_dev_ddl;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
DO $database$
BEGIN
    EXECUTE format('REVOKE ALL ON DATABASE %I FROM PUBLIC', current_database());
    EXECUTE format('GRANT CONNECT ON DATABASE %I TO signer_dev_ddl, signer_dev_api, signer_dev_worker', current_database());
END
$database$;
