-- Local disposable/development credentials only; never run for a retained installation.
BEGIN;
SELECT pg_advisory_xact_lock(173091, 9);
DO $roles$
DECLARE role_name text;
BEGIN
    FOREACH role_name IN ARRAY ARRAY['vks_signer_api', 'vks_signer_signer'] LOOP
        IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = role_name) THEN
            BEGIN
                EXECUTE format('CREATE ROLE %I NOLOGIN', role_name);
            EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL;
            END;
        END IF;
    END LOOP;
END
$roles$;

DO $roles$
DECLARE role_name text;
BEGIN
    FOREACH role_name IN ARRAY ARRAY['signer_dev_ddl', 'signer_dev_api', 'signer_dev_worker'] LOOP
        IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = role_name) THEN
            EXECUTE format('CREATE ROLE %I LOGIN INHERIT', role_name);
        END IF;
        EXECUTE format('ALTER ROLE %I PASSWORD %L', role_name, role_name);
    END LOOP;
END
$roles$;
GRANT vks_signer_api TO signer_dev_api;
GRANT vks_signer_signer TO signer_dev_worker;
COMMIT;
