SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- The self-tests the node adopted for a transfer try: one per try and
-- minimal quorum, with the lifecycle of a ceremony attempt of kind
-- activation. parent_expires_at caps every deadline of the attempt, so a hub
-- cannot keep a share open past it. A self-test goes with its try, at an
-- abort, at the end of the manifest's window or when another try of the same
-- key replaces it, so rows are bounded by the tries the node holds times
-- the minimal quorums of their target versions. There is no reference to
-- accounts: a new holder has no account row of the account.
CREATE TABLE public.transfer_self_tests (
    attempt_id uuid NOT NULL,
    account_id uuid NOT NULL,
    key_epoch bigint NOT NULL,
    try_attempt_id uuid NOT NULL,
    quorum_signer_ids uuid[] NOT NULL,
    state text NOT NULL,
    request_bytes bytea NOT NULL,
    request_hash text NOT NULL,
    response_bytes bytea,
    response_hash text,
    error_code text,
    error_detail text,
    expires_at timestamp with time zone NOT NULL,
    parent_expires_at timestamp with time zone NOT NULL,
    started_at timestamp with time zone,
    ended_at timestamp with time zone,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    CONSTRAINT transfer_self_tests_key_epoch_check CHECK ((key_epoch >= 1)),
    CONSTRAINT transfer_self_tests_quorum_signer_ids_check CHECK (((cardinality(quorum_signer_ids) >= 1) AND (cardinality(quorum_signer_ids) <= 5))),
    CONSTRAINT transfer_self_tests_state_check CHECK ((state = ANY (ARRAY['pending'::text, 'running'::text, 'succeeded'::text, 'failed'::text, 'expired'::text, 'native_state_lost'::text]))),
    CONSTRAINT transfer_self_tests_request_bytes_check CHECK (((octet_length(request_bytes) >= 1) AND (octet_length(request_bytes) <= 1024))),
    CONSTRAINT transfer_self_tests_request_hash_check CHECK (((char_length(request_hash) = 71) AND ("left"(request_hash, 7) = 'sha256:'::text))),
    CONSTRAINT transfer_self_tests_response_bytes_check CHECK ((octet_length(response_bytes) <= 4096)),
    CONSTRAINT transfer_self_tests_response_hash_check CHECK (((response_hash IS NULL) OR ((char_length(response_hash) = 71) AND ("left"(response_hash, 7) = 'sha256:'::text)))),
    CONSTRAINT transfer_self_tests_error_detail_check CHECK ((char_length(error_detail) <= 256)),
    CONSTRAINT transfer_self_tests_lifecycle_shape_check CHECK ((
CASE state
    WHEN 'pending'::text THEN ((started_at IS NULL) AND (ended_at IS NULL) AND (response_bytes IS NULL) AND (response_hash IS NULL) AND (error_code IS NULL) AND (error_detail IS NULL))
    WHEN 'running'::text THEN ((started_at IS NOT NULL) AND (ended_at IS NULL) AND (response_bytes IS NULL) AND (response_hash IS NULL) AND (error_code IS NULL) AND (error_detail IS NULL))
    WHEN 'succeeded'::text THEN ((started_at IS NOT NULL) AND (ended_at IS NOT NULL) AND (error_code IS NULL) AND (error_detail IS NULL) AND (octet_length(response_bytes) > 0) AND (response_hash IS NOT NULL))
    WHEN 'failed'::text THEN ((started_at IS NOT NULL) AND (ended_at IS NOT NULL) AND (response_bytes IS NULL) AND (response_hash IS NULL) AND (char_length(error_code) > 0))
    WHEN 'native_state_lost'::text THEN ((started_at IS NOT NULL) AND (ended_at IS NOT NULL) AND (response_bytes IS NULL) AND (response_hash IS NULL) AND (char_length(error_code) > 0))
    WHEN 'expired'::text THEN ((ended_at IS NOT NULL) AND (response_bytes IS NULL) AND (response_hash IS NULL) AND (char_length(error_code) > 0))
    ELSE false
END IS TRUE)),
    CONSTRAINT transfer_self_tests_expires_at_check CHECK ((expires_at <= parent_expires_at))
);

ALTER TABLE ONLY public.transfer_self_tests
    ADD CONSTRAINT transfer_self_tests_pkey PRIMARY KEY (attempt_id);

ALTER TABLE ONLY public.transfer_self_tests
    ADD CONSTRAINT transfer_self_tests_quorum_key UNIQUE (account_id, key_epoch, quorum_signer_ids);

ALTER TABLE ONLY public.transfer_self_tests
    ADD CONSTRAINT transfer_self_tests_try_fkey FOREIGN KEY (account_id, key_epoch, try_attempt_id) REFERENCES public.transfer_tries(account_id, key_epoch, attempt_id) ON DELETE CASCADE;

CREATE UNIQUE INDEX transfer_self_tests_one_live_per_try ON public.transfer_self_tests USING btree (account_id, key_epoch) WHERE (state = ANY (ARRAY['pending'::text, 'running'::text]));

COMMENT ON INDEX public.transfer_self_tests_one_live_per_try IS 'Enforces at most one pending or running self-test per transfer try.';

-- How many self-tests the node adopted for an account and key epoch within
-- the count's own life: the longest window a transfer manifest may have,
-- from the count's first self-test, whatever window the try that took it
-- has. A count outlives the tries it counted, so a hub that replaces tries
-- or gives them short windows does not start it again; the expiry sweep
-- deletes it after its end, and the end is never extended. Rows are
-- bounded by the accounts the node took a self-test for times their key
-- epochs. There is no reference to tries or accounts.
CREATE TABLE public.transfer_self_test_counts (
    account_id uuid NOT NULL,
    key_epoch bigint NOT NULL,
    started integer NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    CONSTRAINT transfer_self_test_counts_key_epoch_check CHECK ((key_epoch >= 1)),
    CONSTRAINT transfer_self_test_counts_started_check CHECK (((started >= 1) AND (started <= 320)))
);

ALTER TABLE ONLY public.transfer_self_test_counts
    ADD CONSTRAINT transfer_self_test_counts_pkey PRIMARY KEY (account_id, key_epoch);

CREATE INDEX transfer_self_test_counts_expiry_idx ON public.transfer_self_test_counts USING btree (expires_at);

COMMENT ON INDEX public.transfer_self_test_counts_expiry_idx IS 'Serves the sweep that deletes the counts whose window ended, oldest first.';

-- The signer process adopts self-tests, moves them through their lifecycle
-- and marks the live ones lost at a restart; a self-test goes only with its
-- try, by the cascade. It takes, starts again and sweeps the counts. The API
-- role has no grant on the tables.
GRANT SELECT, INSERT ON TABLE public.transfer_self_tests TO vks_signer_signer;
GRANT UPDATE (state, response_bytes, response_hash, error_code, error_detail, started_at, ended_at, updated_at) ON TABLE public.transfer_self_tests TO vks_signer_signer;
GRANT SELECT, INSERT, DELETE ON TABLE public.transfer_self_test_counts TO vks_signer_signer;
GRANT UPDATE (started, expires_at, updated_at) ON TABLE public.transfer_self_test_counts TO vks_signer_signer;
