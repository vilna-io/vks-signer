SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

DROP INDEX public.transactions_expiry_sweep_idx;
DROP INDEX public.vaults_expiry_sweep_idx;

REVOKE UPDATE(updated_at) ON TABLE public.vaults FROM vks_signer_signer;
REVOKE UPDATE(state) ON TABLE public.vaults FROM vks_signer_signer;
