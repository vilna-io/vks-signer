SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- Irreversible data loss: transactions in participation_completed return to signing. Recover by rolling forward with a new migration.
-- lint:lossy-down the populated downgrade is the supported path: a test pins that completed participation returns to signing.
-- Stop new writers before downgrade; retain custody, attempts and results.
UPDATE public.transactions
SET state = 'signing'
WHERE state = 'participation_completed'
  AND raw_transaction IS NULL AND transaction_hash IS NULL
  AND result_payload_bytes IS NULL AND result_payload_hash IS NULL
  AND result_form IS NULL AND failure_code IS NULL AND failure_detail IS NULL;

ALTER TABLE public.transactions DROP CONSTRAINT transactions_state_check,
    DROP CONSTRAINT transactions_lifecycle_shape_check;
ALTER TABLE public.transactions ADD CONSTRAINT transactions_state_check CHECK ((state = ANY (ARRAY['pending_decision'::text, 'approved'::text, 'rejected'::text, 'signing'::text, 'signed'::text, 'failed'::text, 'expired'::text]))),
    ADD CONSTRAINT transactions_lifecycle_shape_check CHECK ((
CASE state
    WHEN 'pending_decision'::text THEN ((decision IS NULL) AND (decision_source IS NULL) AND (decision_artifact_bytes IS NULL) AND (decision_artifact_hash IS NULL) AND (decided_at IS NULL) AND (signing_attempt_id IS NULL) AND (signing_attempt_kind IS NULL) AND (raw_transaction IS NULL) AND (transaction_hash IS NULL) AND (result_payload_bytes IS NULL) AND (result_payload_hash IS NULL) AND (failure_code IS NULL) AND (failure_detail IS NULL))
    WHEN 'approved'::text THEN ((decision = 'approved'::text) AND (decision_source = 'manager'::text) AND (octet_length(decision_artifact_bytes) > 0) AND (decision_artifact_hash IS NOT NULL) AND (decided_at IS NOT NULL) AND (signing_attempt_id IS NULL) AND (signing_attempt_kind IS NULL) AND (raw_transaction IS NULL) AND (transaction_hash IS NULL) AND (result_payload_bytes IS NULL) AND (result_payload_hash IS NULL) AND (failure_code IS NULL) AND (failure_detail IS NULL))
    WHEN 'rejected'::text THEN ((decision = 'rejected'::text) AND (decision_source = 'manager'::text) AND (octet_length(decision_artifact_bytes) > 0) AND (decision_artifact_hash IS NOT NULL) AND (decided_at IS NOT NULL) AND (signing_attempt_id IS NULL) AND (signing_attempt_kind IS NULL) AND (raw_transaction IS NULL) AND (transaction_hash IS NULL) AND (result_payload_bytes IS NULL) AND (result_payload_hash IS NULL) AND (failure_code IS NULL) AND (failure_detail IS NULL))
    WHEN 'signing'::text THEN ((decision = 'approved'::text) AND (decision_source = 'manager'::text) AND (octet_length(decision_artifact_bytes) > 0) AND (decision_artifact_hash IS NOT NULL) AND (decided_at IS NOT NULL) AND (signing_attempt_id IS NOT NULL) AND (signing_attempt_kind = 'signing'::text) AND (raw_transaction IS NULL) AND (transaction_hash IS NULL) AND (result_payload_bytes IS NULL) AND (result_payload_hash IS NULL) AND (failure_code IS NULL) AND (failure_detail IS NULL))
    WHEN 'signed'::text THEN ((decision = 'approved'::text) AND (decision_source = 'manager'::text) AND (octet_length(decision_artifact_bytes) > 0) AND (decision_artifact_hash IS NOT NULL) AND (decided_at IS NOT NULL) AND (signing_attempt_id IS NOT NULL) AND (signing_attempt_kind = 'signing'::text) AND (octet_length(raw_transaction) > 0) AND (transaction_hash IS NOT NULL) AND (octet_length(result_payload_bytes) > 0) AND (result_payload_hash IS NOT NULL) AND (failure_code IS NULL) AND (failure_detail IS NULL))
    WHEN 'failed'::text THEN ((raw_transaction IS NULL) AND (transaction_hash IS NULL) AND (result_payload_bytes IS NULL) AND (result_payload_hash IS NULL) AND (char_length(failure_code) > 0) AND (((decision = 'approved'::text) AND (decision_source = 'manager'::text) AND (octet_length(decision_artifact_bytes) > 0) AND (decision_artifact_hash IS NOT NULL) AND (decided_at IS NOT NULL) AND (signing_attempt_id IS NOT NULL) AND (signing_attempt_kind = 'signing'::text)) OR ((decision IS NULL) AND (decision_source IS NULL) AND (decision_artifact_bytes IS NULL) AND (decision_artifact_hash IS NULL) AND (decided_at IS NULL) AND (signing_attempt_id IS NULL) AND (signing_attempt_kind IS NULL))))
    WHEN 'expired'::text THEN ((raw_transaction IS NULL) AND (transaction_hash IS NULL) AND (result_payload_bytes IS NULL) AND (result_payload_hash IS NULL) AND (char_length(failure_code) > 0) AND (((decision IS NULL) AND (decision_source IS NULL) AND (decision_artifact_bytes IS NULL) AND (decision_artifact_hash IS NULL) AND (decided_at IS NULL) AND (signing_attempt_id IS NULL) AND (signing_attempt_kind IS NULL)) OR ((decision = 'approved'::text) AND (decision_source = 'manager'::text) AND (octet_length(decision_artifact_bytes) > 0) AND (decision_artifact_hash IS NOT NULL) AND (decided_at IS NOT NULL) AND (signing_attempt_id IS NULL) AND (signing_attempt_kind IS NULL)) OR ((decision = 'approved'::text) AND (decision_source = 'manager'::text) AND (octet_length(decision_artifact_bytes) > 0) AND (decision_artifact_hash IS NOT NULL) AND (decided_at IS NOT NULL) AND (signing_attempt_id IS NOT NULL) AND (signing_attempt_kind = 'signing'::text))))
    ELSE false
END IS TRUE));
