SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- A seat's new holder inserts its account row active before the row of the
-- certificate it stands on: the certificate's row references the account's
-- epoch, and the epoch's the account. The reference from the account to its
-- active certificate is therefore checked at commit, as the one to its
-- active epoch already is.
ALTER TABLE public.accounts ALTER CONSTRAINT accounts_active_certificate_fkey DEFERRABLE INITIALLY DEFERRED;

-- The switch to a later certificate rewrites the account manifest, which
-- signing reads the key epoch and vault of. The API role, which reads
-- accounts, gets nothing.
GRANT UPDATE (manifest_canonical, account_manifest_hash) ON TABLE public.accounts TO vks_signer_signer;

COMMENT ON COLUMN public.accounts.key_epoch IS 'Read by account_id; written at activation and by the switch to a later certificate of the account. No separate index is needed: process roles cannot delete or change account epoch identities.';

COMMENT ON COLUMN public.accounts.active_certificate_hash IS 'Read by account_id; written at activation and by the switch. No separate index is needed: account certificates are append-only and process roles cannot update or delete them.';

-- A transaction the manager approved for a key epoch its account left is
-- closed without a signing attempt: failed admits the approved decision with
-- its artifact and time and no attempt, the shape approved leaves. Every
-- other shape is as before.
ALTER TABLE public.transactions DROP CONSTRAINT transactions_lifecycle_shape_check,
    ADD CONSTRAINT transactions_lifecycle_shape_check CHECK ((
CASE state
    WHEN 'pending_decision'::text THEN ((decision IS NULL) AND (decision_source IS NULL) AND (decision_artifact_bytes IS NULL) AND (decision_artifact_hash IS NULL) AND (decided_at IS NULL) AND (signing_attempt_id IS NULL) AND (signing_attempt_kind IS NULL) AND (raw_transaction IS NULL) AND (transaction_hash IS NULL) AND (result_payload_bytes IS NULL) AND (result_payload_hash IS NULL) AND (failure_code IS NULL) AND (failure_detail IS NULL))
    WHEN 'approved'::text THEN ((decision = 'approved'::text) AND (decision_source = 'manager'::text) AND (octet_length(decision_artifact_bytes) > 0) AND (decision_artifact_hash IS NOT NULL) AND (decided_at IS NOT NULL) AND (signing_attempt_id IS NULL) AND (signing_attempt_kind IS NULL) AND (raw_transaction IS NULL) AND (transaction_hash IS NULL) AND (result_payload_bytes IS NULL) AND (result_payload_hash IS NULL) AND (failure_code IS NULL) AND (failure_detail IS NULL))
    WHEN 'rejected'::text THEN ((decision = 'rejected'::text) AND (decision_source = 'manager'::text) AND (octet_length(decision_artifact_bytes) > 0) AND (decision_artifact_hash IS NOT NULL) AND (decided_at IS NOT NULL) AND (signing_attempt_id IS NULL) AND (signing_attempt_kind IS NULL) AND (raw_transaction IS NULL) AND (transaction_hash IS NULL) AND (result_payload_bytes IS NULL) AND (result_payload_hash IS NULL) AND (failure_code IS NULL) AND (failure_detail IS NULL))
    WHEN 'signing'::text THEN ((decision = 'approved'::text) AND (decision_source = 'manager'::text) AND (octet_length(decision_artifact_bytes) > 0) AND (decision_artifact_hash IS NOT NULL) AND (decided_at IS NOT NULL) AND (signing_attempt_id IS NOT NULL) AND (signing_attempt_kind = 'signing'::text) AND (raw_transaction IS NULL) AND (transaction_hash IS NULL) AND (result_payload_bytes IS NULL) AND (result_payload_hash IS NULL) AND (failure_code IS NULL) AND (failure_detail IS NULL))
    WHEN 'participation_completed'::text THEN ((decision = 'approved'::text) AND (decision_source = 'manager'::text) AND (octet_length(decision_artifact_bytes) > 0) AND (decision_artifact_hash IS NOT NULL) AND (decided_at IS NOT NULL) AND (signing_attempt_id IS NOT NULL) AND (signing_attempt_kind = 'signing'::text) AND (raw_transaction IS NULL) AND (transaction_hash IS NULL) AND (result_payload_bytes IS NULL) AND (result_payload_hash IS NULL) AND (result_form IS NULL) AND (failure_code IS NULL) AND (failure_detail IS NULL))
    WHEN 'signed'::text THEN ((decision = 'approved'::text) AND (decision_source = 'manager'::text) AND (octet_length(decision_artifact_bytes) > 0) AND (decision_artifact_hash IS NOT NULL) AND (decided_at IS NOT NULL) AND (signing_attempt_id IS NOT NULL) AND (signing_attempt_kind = 'signing'::text) AND (octet_length(raw_transaction) > 0) AND (transaction_hash IS NOT NULL) AND (octet_length(result_payload_bytes) > 0) AND (result_payload_hash IS NOT NULL) AND (failure_code IS NULL) AND (failure_detail IS NULL))
    WHEN 'failed'::text THEN ((raw_transaction IS NULL) AND (transaction_hash IS NULL) AND (result_payload_bytes IS NULL) AND (result_payload_hash IS NULL) AND (char_length(failure_code) > 0) AND (((decision = 'approved'::text) AND (decision_source = 'manager'::text) AND (octet_length(decision_artifact_bytes) > 0) AND (decision_artifact_hash IS NOT NULL) AND (decided_at IS NOT NULL) AND (signing_attempt_id IS NOT NULL) AND (signing_attempt_kind = 'signing'::text)) OR ((decision IS NULL) AND (decision_source IS NULL) AND (decision_artifact_bytes IS NULL) AND (decision_artifact_hash IS NULL) AND (decided_at IS NULL) AND (signing_attempt_id IS NULL) AND (signing_attempt_kind IS NULL)) OR ((decision = 'approved'::text) AND (decision_source = 'manager'::text) AND (octet_length(decision_artifact_bytes) > 0) AND (decision_artifact_hash IS NOT NULL) AND (decided_at IS NOT NULL) AND (signing_attempt_id IS NULL) AND (signing_attempt_kind IS NULL))))
    WHEN 'expired'::text THEN ((raw_transaction IS NULL) AND (transaction_hash IS NULL) AND (result_payload_bytes IS NULL) AND (result_payload_hash IS NULL) AND (char_length(failure_code) > 0) AND (((decision IS NULL) AND (decision_source IS NULL) AND (decision_artifact_bytes IS NULL) AND (decision_artifact_hash IS NULL) AND (decided_at IS NULL) AND (signing_attempt_id IS NULL) AND (signing_attempt_kind IS NULL)) OR ((decision = 'approved'::text) AND (decision_source = 'manager'::text) AND (octet_length(decision_artifact_bytes) > 0) AND (decision_artifact_hash IS NOT NULL) AND (decided_at IS NOT NULL) AND (signing_attempt_id IS NULL) AND (signing_attempt_kind IS NULL)) OR ((decision = 'approved'::text) AND (decision_source = 'manager'::text) AND (octet_length(decision_artifact_bytes) > 0) AND (decision_artifact_hash IS NOT NULL) AND (decided_at IS NOT NULL) AND (signing_attempt_id IS NOT NULL) AND (signing_attempt_kind = 'signing'::text))))
    ELSE false
END IS TRUE));

-- The switch closes the account's transactions that are still open and
-- bound to another key epoch. The closures read the open rows of the
-- account alone, so that an account's ended history, which grows without
-- bound, is not read under the vault and account locks the switch holds.
CREATE INDEX transactions_switch_closure_idx ON public.transactions USING btree (account_id) WHERE (state = ANY (ARRAY['pending_decision'::text, 'approved'::text, 'signing'::text]));

COMMENT ON INDEX public.transactions_switch_closure_idx IS 'Serves the switch''s closures of an account''s open transactions, TransactionFailOfOtherEpochs and TransactionFailSigningOfOtherEpochs: they read the account''s undecided, approved and signing rows and no ended history while the switch holds the vault and account locks.';
