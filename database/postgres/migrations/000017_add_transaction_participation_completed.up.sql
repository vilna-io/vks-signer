SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

ALTER TABLE public.transactions DROP CONSTRAINT transactions_state_check,
    DROP CONSTRAINT transactions_lifecycle_shape_check;
ALTER TABLE public.transactions ADD CONSTRAINT transactions_state_check CHECK ((state = ANY (ARRAY['pending_decision'::text, 'approved'::text, 'rejected'::text, 'signing'::text, 'participation_completed'::text, 'signed'::text, 'failed'::text, 'expired'::text]))),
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

-- Repair only the current, fully bound resultless local success.
UPDATE public.transactions AS t
SET state = 'participation_completed',
    updated_at = GREATEST(t.updated_at, a.ended_at)
FROM public.ceremony_attempts AS a
WHERE t.state = 'signing'
  AND t.signing_attempt_id = a.attempt_id
  AND t.account_id = a.account_id
  AND t.key_epoch = a.key_epoch
  AND t.signing_attempt_kind = a.kind
  AND a.kind = 'signing'
  AND a.state = 'succeeded'
  AND a.response_bytes IS NULL AND a.response_hash IS NULL
  AND a.error_code IS NULL AND a.error_detail IS NULL
  AND a.ended_at IS NOT NULL
  AND t.raw_transaction IS NULL AND t.transaction_hash IS NULL
  AND t.result_payload_bytes IS NULL AND t.result_payload_hash IS NULL
  AND t.result_form IS NULL AND t.failure_code IS NULL AND t.failure_detail IS NULL;
