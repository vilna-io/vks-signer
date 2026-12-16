SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

REVOKE USAGE ON SCHEMA public FROM vks_signer_api, vks_signer_signer;
