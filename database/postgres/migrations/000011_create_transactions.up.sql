SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- The transaction intents the node received for an account epoch: the intent
-- with its view, the managers' decision, the signing attempt and its result.
-- A transaction the manager approved for a key epoch its account left is
-- closed as failed without a signing attempt.
CREATE TABLE public.transactions (
    intent_id uuid NOT NULL,
    account_id uuid NOT NULL,
    key_epoch bigint NOT NULL,
    kind text NOT NULL,
    chain_gid text NOT NULL,
    state text NOT NULL,
    intent_bytes bytea NOT NULL,
    intent_hash text NOT NULL,
    decision text,
    decision_source text,
    decision_artifact_bytes bytea,
    decision_artifact_hash text,
    decided_at timestamp with time zone,
    signing_attempt_id uuid,
    signing_attempt_kind text,
    raw_transaction bytea,
    transaction_hash text,
    result_payload_bytes bytea,
    result_payload_hash text,
    failure_code text,
    failure_detail text,
    received_at timestamp with time zone NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    view jsonb NOT NULL,
    result_form text,
    CONSTRAINT transactions_chain_gid_check CHECK ((char_length(chain_gid) > 0)),
    CONSTRAINT transactions_decision_artifact_hash_check CHECK (((decision_artifact_hash IS NULL) OR ((char_length(decision_artifact_hash) = 71) AND ("left"(decision_artifact_hash, 7) = 'sha256:'::text)))),
    CONSTRAINT transactions_decision_check CHECK (((decision IS NULL) OR (decision = ANY (ARRAY['approved'::text, 'rejected'::text])))),
    CONSTRAINT transactions_decision_source_check CHECK (((decision_source IS NULL) OR (decision_source = 'manager'::text))),
    CONSTRAINT transactions_expiry_check CHECK ((expires_at > received_at)),
    CONSTRAINT transactions_intent_bytes_check CHECK ((octet_length(intent_bytes) > 0)),
    CONSTRAINT transactions_intent_hash_check CHECK (((char_length(intent_hash) = 71) AND ("left"(intent_hash, 7) = 'sha256:'::text))),
    CONSTRAINT transactions_key_epoch_check CHECK ((key_epoch >= 0)),
    CONSTRAINT transactions_result_form_bundle_check CHECK (((result_form IS NULL) = (transaction_hash IS NULL))),
    CONSTRAINT transactions_result_form_check CHECK (((result_form IS NULL) OR (result_form = ANY (ARRAY['transaction'::text, 'ingredient'::text])))),
    CONSTRAINT transactions_result_payload_hash_check CHECK (((result_payload_hash IS NULL) OR ((char_length(result_payload_hash) = 71) AND ("left"(result_payload_hash, 7) = 'sha256:'::text)))),
    CONSTRAINT transactions_signing_attempt_bundle_check CHECK ((((signing_attempt_id IS NULL) AND (signing_attempt_kind IS NULL)) OR ((signing_attempt_id IS NOT NULL) AND (signing_attempt_kind = 'signing'::text)))),
    CONSTRAINT transactions_signing_attempt_kind_check CHECK (((signing_attempt_kind IS NULL) OR (signing_attempt_kind = 'signing'::text))),
    CONSTRAINT transactions_transaction_hash_check CHECK (((transaction_hash IS NULL) OR (char_length(transaction_hash) > 0))),
    CONSTRAINT transactions_state_check CHECK ((state = ANY (ARRAY['pending_decision'::text, 'approved'::text, 'rejected'::text, 'signing'::text, 'participation_completed'::text, 'signed'::text, 'failed'::text, 'expired'::text]))),
    CONSTRAINT transactions_kind_check CHECK (((octet_length(kind) > 0) AND (octet_length(kind) <= 64) AND ((kind = ANY (ARRAY['transfer'::text, 'erc20_transfer'::text, 'erc20_approve'::text, 'delegation'::text, 'sponsor_envelope'::text, 'sponsor_delegation'::text, 'trc20_transfer'::text, 'account_create'::text, 'stake'::text, 'delegate_resource'::text, 'undelegate_resource'::text, 'unstake'::text, 'withdraw_unstaked'::text, 'contract_call'::text, 'transaction'::text])) OR ((state = 'failed'::text) AND (failure_code = 'INTENT_INVALID'::text))))),
    CONSTRAINT transactions_view_vsize_check CHECK (((((view -> 'body'::text) ->> 'family'::text) IS DISTINCT FROM 'bitcoin'::text) OR (((jsonb_typeof(((view -> 'body'::text) -> 'action'::text)) = 'object'::text) AND (((view -> 'body'::text) -> 'action'::text) ? 'vsize'::text)) IS TRUE))),
    CONSTRAINT transactions_view_tron_reference_check CHECK (((((view -> 'body'::text) ->> 'family'::text) IS DISTINCT FROM 'tron'::text) OR (((view -> 'body'::text) ?& ARRAY['ref_block_bytes'::text, 'ref_block_hash'::text, 'timestamp_unix_ms'::text, 'expiration_unix_ms'::text]) IS TRUE))),
    CONSTRAINT transactions_lifecycle_shape_check CHECK ((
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
END IS TRUE))
);

ALTER TABLE ONLY public.transactions
    ADD CONSTRAINT transactions_pkey PRIMARY KEY (intent_id);

ALTER TABLE ONLY public.transactions
    ADD CONSTRAINT transactions_epoch_identity_fkey FOREIGN KEY (account_id, key_epoch) REFERENCES public.account_epochs(account_id, key_epoch) ON DELETE RESTRICT;

ALTER TABLE ONLY public.transactions
    ADD CONSTRAINT transactions_signing_attempt_identity_fkey FOREIGN KEY (signing_attempt_id, account_id, key_epoch, signing_attempt_kind) REFERENCES public.ceremony_attempts(attempt_id, account_id, key_epoch, kind) ON DELETE RESTRICT;

CREATE INDEX transactions_epoch_fkey_idx ON public.transactions USING btree (account_id, key_epoch);

COMMENT ON INDEX public.transactions_epoch_fkey_idx IS 'Supports transaction lookup by immutable signing epoch and parent-row maintenance.';

CREATE INDEX transactions_expiry_sweep_idx ON public.transactions USING btree (expires_at, intent_id) WHERE (state = ANY (ARRAY['pending_decision'::text, 'approved'::text]));

COMMENT ON INDEX public.transactions_expiry_sweep_idx IS 'Serves the expiry sweep: intents still awaiting a decision or a signature, by window.';

CREATE INDEX transactions_page_idx ON public.transactions USING btree (received_at DESC, intent_id DESC);

COMMENT ON INDEX public.transactions_page_idx IS 'Serves deterministic manager transaction pages ordered by received time and identifier.';

CREATE UNIQUE INDEX transactions_signing_attempt_key ON public.transactions USING btree (signing_attempt_id) WHERE (signing_attempt_id IS NOT NULL);

COMMENT ON INDEX public.transactions_signing_attempt_key IS 'Prevents one signer ceremony result from completing multiple transaction intents.';

CREATE INDEX transactions_switch_closure_idx ON public.transactions USING btree (account_id) WHERE (state = ANY (ARRAY['pending_decision'::text, 'approved'::text, 'signing'::text]));

COMMENT ON INDEX public.transactions_switch_closure_idx IS 'Serves the switch''s closures of an account''s open transactions, TransactionFailOfOtherEpochs and TransactionFailSigningOfOtherEpochs: they read the account''s undecided, approved and signing rows and no ended history while the switch holds the vault and account locks.';

GRANT SELECT ON TABLE public.transactions TO vks_signer_api;
GRANT SELECT ON TABLE public.transactions TO vks_signer_signer;
GRANT INSERT(intent_id) ON TABLE public.transactions TO vks_signer_signer;
GRANT INSERT(account_id) ON TABLE public.transactions TO vks_signer_signer;
GRANT INSERT(key_epoch) ON TABLE public.transactions TO vks_signer_signer;
GRANT INSERT(kind) ON TABLE public.transactions TO vks_signer_signer;
GRANT INSERT(chain_gid) ON TABLE public.transactions TO vks_signer_signer;
GRANT UPDATE(state) ON TABLE public.transactions TO vks_signer_api;
GRANT INSERT(state),UPDATE(state) ON TABLE public.transactions TO vks_signer_signer;
GRANT INSERT(intent_bytes) ON TABLE public.transactions TO vks_signer_signer;
GRANT INSERT(intent_hash) ON TABLE public.transactions TO vks_signer_signer;
GRANT UPDATE(decision) ON TABLE public.transactions TO vks_signer_api;
GRANT UPDATE(decision_source) ON TABLE public.transactions TO vks_signer_api;
GRANT UPDATE(decision_artifact_bytes) ON TABLE public.transactions TO vks_signer_api;
GRANT UPDATE(decision_artifact_hash) ON TABLE public.transactions TO vks_signer_api;
GRANT UPDATE(decided_at) ON TABLE public.transactions TO vks_signer_api;
GRANT UPDATE(signing_attempt_id) ON TABLE public.transactions TO vks_signer_signer;
GRANT UPDATE(signing_attempt_kind) ON TABLE public.transactions TO vks_signer_signer;
GRANT UPDATE(raw_transaction) ON TABLE public.transactions TO vks_signer_signer;
GRANT UPDATE(transaction_hash) ON TABLE public.transactions TO vks_signer_signer;
GRANT UPDATE(result_payload_bytes) ON TABLE public.transactions TO vks_signer_signer;
GRANT UPDATE(result_payload_hash) ON TABLE public.transactions TO vks_signer_signer;
GRANT INSERT(failure_code),UPDATE(failure_code) ON TABLE public.transactions TO vks_signer_signer;
GRANT UPDATE(failure_detail) ON TABLE public.transactions TO vks_signer_signer;
GRANT INSERT(received_at) ON TABLE public.transactions TO vks_signer_signer;
GRANT INSERT(expires_at) ON TABLE public.transactions TO vks_signer_signer;
GRANT INSERT(created_at) ON TABLE public.transactions TO vks_signer_signer;
GRANT UPDATE(updated_at) ON TABLE public.transactions TO vks_signer_api;
GRANT INSERT(updated_at),UPDATE(updated_at) ON TABLE public.transactions TO vks_signer_signer;
GRANT INSERT(view) ON TABLE public.transactions TO vks_signer_signer;
GRANT UPDATE(result_form) ON TABLE public.transactions TO vks_signer_signer;
