SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- The schema belongs to the migration owner. Only the two runtime roles may
-- use it; what each may do with a table is granted with the table.
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO vks_signer_api, vks_signer_signer;
