SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- The down refuses while an account stands on a certificate above key epoch
-- zero, which the earlier build cannot sign with, and while a transaction
-- was closed after its approval, which the earlier check cannot hold.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.accounts WHERE key_epoch > 0) THEN
        RAISE EXCEPTION 'accounts moved to a later certificate prevent downgrade';
    END IF;
    IF EXISTS (
        SELECT 1
        FROM public.transactions
        WHERE state = 'failed'
          AND decision IS NOT NULL
          AND signing_attempt_id IS NULL) THEN
        RAISE EXCEPTION 'transactions closed for a key epoch change prevent downgrade';
    END IF;
END;
$$;

DROP INDEX public.transactions_switch_closure_idx;

ALTER TABLE public.transactions DROP CONSTRAINT transactions_lifecycle_shape_check,
    ADD CONSTRAINT transactions_lifecycle_shape_check CHECK ((
CASE state
    WHEN 'pending_decision'::text THEN ((decision IS NULL) AND (decision_source IS NULL) AND (decision_artifact_bytes IS NULL) AND (decision_artifact_hash IS NULL) AND (decided_at IS NULL) AND (signing_attempt_id IS NULL) AND (signing_attempt_kind IS NULL) AND (raw_transaction IS NULL) AND (transaction_hash IS NULL) AND (result_payload_bytes IS NULL) AND (result_payload_hash IS NULL) AND (failure_code IS NULL) AND (failure_detail IS NULL))
    WHEN 'approved'::text THEN ((decision = 'approved'::text) AND (decision_source = 'manager'::text) AND (octet_length(decision_artifact_bytes) > 0) AND (decision_artifact_hash IS NOT NULL) AND (decided_at IS NOT NULL) AND (signing_attempt_id IS NULL) AND (signing_attempt_kind IS NULL) AND (raw_transaction IS NULL) AND (transaction_hash IS NULL) AND (result_payload_bytes IS NULL) AND (result_payload_hash IS NULL) AND (failure_code IS NULL) AND (failure_detail IS NULL))
    WHEN 'rejected'::text THEN ((decision = 'rejected'::text) AND (decision_source = 'manager'::text) AND (octet_length(decision_artifact_bytes) > 0) AND (decision_artifact_hash IS NOT NULL) AND (decided_at IS NOT NULL) AND (signing_attempt_id IS NULL) AND (signing_attempt_kind IS NULL) AND (raw_transaction IS NULL) AND (transaction_hash IS NULL) AND (result_payload_bytes IS NULL) AND (result_payload_hash IS NULL) AND (failure_code IS NULL) AND (failure_detail IS NULL))
    WHEN 'signing'::text THEN ((decision = 'approved'::text) AND (decision_source = 'manager'::text) AND (octet_length(decision_artifact_bytes) > 0) AND (decision_artifact_hash IS NOT NULL) AND (decided_at IS NOT NULL) AND (signing_attempt_id IS NOT NULL) AND (signing_attempt_kind = 'signing'::text) AND (raw_transaction IS NULL) AND (transaction_hash IS NULL) AND (result_payload_bytes IS NULL) AND (result_payload_hash IS NULL) AND (failure_code IS NULL) AND (failure_detail IS NULL))
    WHEN 'participation_completed'::text THEN ((decision = 'approved'::text) AND (decision_source = 'manager'::text) AND (octet_length(decision_artifact_bytes) > 0) AND (decision_artifact_hash IS NOT NULL) AND (decided_at IS NOT NULL) AND (signing_attempt_id IS NOT NULL) AND (signing_attempt_kind = 'signing'::text) AND (raw_transaction IS NULL) AND (transaction_hash IS NULL) AND (result_payload_bytes IS NULL) AND (result_payload_hash IS NULL) AND (result_form IS NULL) AND (failure_code IS NULL) AND (failure_detail IS NULL))
    WHEN 'signed'::text THEN ((decision = 'approved'::text) AND (decision_source = 'manager'::text) AND (octet_length(decision_artifact_bytes) > 0) AND (decision_artifact_hash IS NOT NULL) AND (decided_at IS NOT NULL) AND (signing_attempt_id IS NOT NULL) AND (signing_attempt_kind = 'signing'::text) AND (octet_length(raw_transaction) > 0) AND (transaction_hash IS NOT NULL) AND (octet_length(result_payload_bytes) > 0) AND (result_payload_hash IS NOT NULL) AND (failure_code IS NULL) AND (failure_detail IS NULL))
    WHEN 'failed'::text THEN ((raw_transaction IS NULL) AND (transaction_hash IS NULL) AND (result_payload_bytes IS NULL) AND (result_payload_hash IS NULL) AND (char_length(failure_code) > 0) AND (((decision = 'approved'::text) AND (decision_source = 'manager'::text) AND (octet_length(decision_artifact_bytes) > 0) AND (decision_artifact_hash IS NOT NULL) AND (decided_at IS NOT NULL) AND (signing_attempt_id IS NOT NULL) AND (signing_attempt_kind = 'signing'::text)) OR ((decision IS NULL) AND (decision_source IS NULL) AND (decision_artifact_bytes IS NULL) AND (decision_artifact_hash IS NULL) AND (decided_at IS NULL) AND (signing_attempt_id IS NULL) AND (signing_attempt_kind IS NULL))))
    WHEN 'expired'::text THEN ((raw_transaction IS NULL) AND (transaction_hash IS NULL) AND (result_payload_bytes IS NULL) AND (result_payload_hash IS NULL) AND (char_length(failure_code) > 0) AND (((decision IS NULL) AND (decision_source IS NULL) AND (decision_artifact_bytes IS NULL) AND (decision_artifact_hash IS NULL) AND (decided_at IS NULL) AND (signing_attempt_id IS NULL) AND (signing_attempt_kind IS NULL)) OR ((decision = 'approved'::text) AND (decision_source = 'manager'::text) AND (octet_length(decision_artifact_bytes) > 0) AND (decision_artifact_hash IS NOT NULL) AND (decided_at IS NOT NULL) AND (signing_attempt_id IS NULL) AND (signing_attempt_kind IS NULL)) OR ((decision = 'approved'::text) AND (decision_source = 'manager'::text) AND (octet_length(decision_artifact_bytes) > 0) AND (decision_artifact_hash IS NOT NULL) AND (decided_at IS NOT NULL) AND (signing_attempt_id IS NOT NULL) AND (signing_attempt_kind = 'signing'::text))))
    ELSE false
END IS TRUE));

REVOKE UPDATE (manifest_canonical, account_manifest_hash) ON TABLE public.accounts FROM vks_signer_signer;

COMMENT ON COLUMN public.accounts.key_epoch IS 'Read by account_id and updated during activation. No separate index is needed: process roles cannot delete or change account epoch identities.';

COMMENT ON COLUMN public.accounts.active_certificate_hash IS 'Read by account_id and updated during activation. No separate index is needed: account certificates are append-only and process roles cannot update or delete them.';

ALTER TABLE public.accounts ALTER CONSTRAINT accounts_active_certificate_fkey NOT DEFERRABLE;
