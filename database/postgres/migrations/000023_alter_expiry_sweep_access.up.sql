SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- The signer process retires undecided invitations and intents whose window
-- closed (VaultExpireSweep, TransactionExpireSweep). It already holds UPDATE on
-- the transaction columns the sweep writes. It held none on the vault's state,
-- which only the API role could change, because the API records the manager's
-- decision there. The two columns below are all the sweep writes on a vault.
-- This is not a way to forge a decision: moving a vault to accepted or rejected
-- needs the decision columns, which the signer still cannot write, and
-- vaults_lifecycle_shape_check refuses the state without them.
GRANT UPDATE(state) ON TABLE public.vaults TO vks_signer_signer;
GRANT UPDATE(updated_at) ON TABLE public.vaults TO vks_signer_signer;

-- Both sweeps select by window, longest overdue first, over the rows still
-- awaiting an outcome. The partial indexes hold only those rows, so the sweep
-- reads the handful that are open instead of every row ever received.
CREATE INDEX vaults_expiry_sweep_idx ON public.vaults USING btree (expires_at, vault_id) WHERE (state = 'invited'::text);

COMMENT ON INDEX public.vaults_expiry_sweep_idx IS 'Serves the expiry sweep: invitations still awaiting a decision, by window.';

CREATE INDEX transactions_expiry_sweep_idx ON public.transactions USING btree (expires_at, intent_id) WHERE (state = ANY (ARRAY['pending_decision'::text, 'approved'::text]));

COMMENT ON INDEX public.transactions_expiry_sweep_idx IS 'Serves the expiry sweep: intents still awaiting a decision or a signature, by window.';
