SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- The transfers of accounts' keys to a later version of their vault that the
-- node admitted: one try per account, with its key epoch, the attempt and the
-- manifest it was admitted with, the target version, the base certificate it
-- starts from, the node's role and own seat, and the end of the manifest's
-- window, at which it is deleted. A hub may name any key epoch of an account,
-- so a try the node admits replaces the stored one whatever its key epoch; the
-- self-tests and the share of a replaced try go with it, by their cascades.
-- The key attestation is the one the node signed for the try, stored once and
-- answered byte for byte. There is no reference to accounts: a new holder has
-- no account row of the account.
CREATE TABLE public.transfer_tries (
    account_id uuid NOT NULL,
    key_epoch bigint NOT NULL,
    vault_id uuid NOT NULL,
    attempt_id uuid NOT NULL,
    manifest_canonical bytea NOT NULL,
    manifest_hash text NOT NULL,
    target_vault_hash text NOT NULL,
    base_certificate_hash text NOT NULL,
    base_key_epoch bigint NOT NULL,
    role text NOT NULL,
    own_seat text NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    admitted_at timestamp with time zone NOT NULL,
    key_attestation_canonical bytea,
    key_attestation_signature bytea,
    key_attested_at timestamp with time zone,
    CONSTRAINT transfer_tries_key_epoch_check CHECK ((key_epoch >= 1)),
    CONSTRAINT transfer_tries_manifest_canonical_check CHECK (((octet_length(manifest_canonical) >= 1) AND (octet_length(manifest_canonical) <= 2048))),
    CONSTRAINT transfer_tries_manifest_hash_check CHECK (((char_length(manifest_hash) = 71) AND ("left"(manifest_hash, 7) = 'sha256:'::text))),
    CONSTRAINT transfer_tries_target_vault_hash_check CHECK (((char_length(target_vault_hash) = 71) AND ("left"(target_vault_hash, 7) = 'sha256:'::text))),
    CONSTRAINT transfer_tries_base_certificate_hash_check CHECK (((char_length(base_certificate_hash) = 71) AND ("left"(base_certificate_hash, 7) = 'sha256:'::text))),
    CONSTRAINT transfer_tries_base_key_epoch_check CHECK (((base_key_epoch >= 0) AND (base_key_epoch < key_epoch))),
    CONSTRAINT transfer_tries_role_check CHECK ((role = ANY (ARRAY['kept'::text, 'new'::text]))),
    CONSTRAINT transfer_tries_own_seat_check CHECK (((char_length(own_seat) >= 1) AND (char_length(own_seat) <= 256))),
    CONSTRAINT transfer_tries_key_attestation_canonical_check CHECK ((octet_length(key_attestation_canonical) <= 2048)),
    CONSTRAINT transfer_tries_key_attestation_signature_check CHECK ((octet_length(key_attestation_signature) = 64)),
    CONSTRAINT transfer_tries_key_attestation_shape_check CHECK ((((key_attestation_canonical IS NULL) AND (key_attestation_signature IS NULL) AND (key_attested_at IS NULL)) OR ((key_attestation_canonical IS NOT NULL) AND (key_attestation_signature IS NOT NULL) AND (key_attested_at IS NOT NULL))))
);

ALTER TABLE ONLY public.transfer_tries
    ADD CONSTRAINT transfer_tries_attempt_id_key UNIQUE (attempt_id);

ALTER TABLE ONLY public.transfer_tries
    ADD CONSTRAINT transfer_tries_attempt_key UNIQUE (account_id, key_epoch, attempt_id);

ALTER TABLE ONLY public.transfer_tries
    ADD CONSTRAINT transfer_tries_pkey PRIMARY KEY (account_id, key_epoch);

ALTER TABLE ONLY public.transfer_tries
    ADD CONSTRAINT transfer_tries_vault_fkey FOREIGN KEY (vault_id) REFERENCES public.vaults(vault_id) ON DELETE RESTRICT;

CREATE INDEX transfer_tries_expiry_idx ON public.transfer_tries USING btree (expires_at);

COMMENT ON INDEX public.transfer_tries_expiry_idx IS 'Serves the sweep that deletes the tries whose manifest window ended, oldest first.';

CREATE UNIQUE INDEX transfer_tries_one_per_account_key ON public.transfer_tries USING btree (account_id);

COMMENT ON INDEX public.transfer_tries_one_per_account_key IS 'Enforces one transfer try per account: a try the node admits replaces the stored one, whatever its key epoch.';

-- The signer process admits, replaces, aborts and sweeps tries and signs a
-- try's key attestation once. The API role has no grant on the tables of
-- transfers; the management API shows a transfer only through the audit
-- events it lists.
GRANT SELECT,INSERT,DELETE ON TABLE public.transfer_tries TO vks_signer_signer;
GRANT UPDATE(key_attestation_canonical) ON TABLE public.transfer_tries TO vks_signer_signer;
GRANT UPDATE(key_attestation_signature) ON TABLE public.transfer_tries TO vks_signer_signer;
GRANT UPDATE(key_attested_at) ON TABLE public.transfer_tries TO vks_signer_signer;

-- The seat share a seat's new holder holds for an account, sealed: one per
-- account, with the try it belongs to, the suite and backend version it is
-- sealed under and its own public share. A share that names its try goes with
-- it; one an acceptance the node signed attests is detached from its try (a
-- null attempt disables restored_shares_try_fkey for the row, MATCH SIMPLE)
-- and survives the try's deletion. There is no reference to accounts, and the
-- share is never in key_material: a new holder has no account row of the
-- account.
CREATE TABLE public.restored_shares (
    account_id uuid NOT NULL,
    key_epoch bigint NOT NULL,
    attempt_id uuid,
    seat text NOT NULL,
    suite text NOT NULL,
    backend_version text NOT NULL,
    sealed_bytes bytea NOT NULL,
    sealed_hash text NOT NULL,
    own_public_share bytea NOT NULL,
    stored_at timestamp with time zone NOT NULL,
    CONSTRAINT restored_shares_key_epoch_check CHECK ((key_epoch >= 1)),
    CONSTRAINT restored_shares_seat_check CHECK (((char_length(seat) >= 1) AND (char_length(seat) <= 256))),
    CONSTRAINT restored_shares_suite_check CHECK ((char_length(suite) > 0)),
    CONSTRAINT restored_shares_backend_version_check CHECK ((char_length(backend_version) > 0)),
    CONSTRAINT restored_shares_sealed_bytes_check CHECK ((octet_length(sealed_bytes) > 0)),
    CONSTRAINT restored_shares_sealed_hash_check CHECK (((char_length(sealed_hash) = 71) AND ("left"(sealed_hash, 7) = 'sha256:'::text))),
    CONSTRAINT restored_shares_own_public_share_check CHECK ((octet_length(own_public_share) = 33))
);

COMMENT ON COLUMN public.restored_shares.attempt_id IS 'The try the share belongs to and goes with; null once an acceptance the node signed attests the share, after which no abort, replacement or sweep removes it.';

ALTER TABLE ONLY public.restored_shares
    ADD CONSTRAINT restored_shares_pkey PRIMARY KEY (account_id);

ALTER TABLE ONLY public.restored_shares
    ADD CONSTRAINT restored_shares_try_fkey FOREIGN KEY (account_id, key_epoch, attempt_id) REFERENCES public.transfer_tries(account_id, key_epoch, attempt_id) ON DELETE CASCADE;

-- The signer process reads and locks a share, detaches it from its try and
-- deletes it when the switch takes it. A share is never rewritten.
GRANT SELECT,DELETE ON TABLE public.restored_shares TO vks_signer_signer;
GRANT UPDATE(attempt_id) ON TABLE public.restored_shares TO vks_signer_signer;

-- The node's own public share of an account at a key epoch, as it read it
-- from its own key attestation in the certificate or from its share: one per
-- account and key epoch, the first value read kept. Every later try of the
-- account and epoch reads it here, so a hub that aborts and reopens tries
-- cannot make the node open the share again. Rows are bounded by the key
-- material the node holds.
CREATE TABLE public.own_public_shares (
    account_id uuid NOT NULL,
    key_epoch bigint NOT NULL,
    own_public_share bytea NOT NULL,
    read_at timestamp with time zone NOT NULL,
    CONSTRAINT own_public_shares_key_epoch_check CHECK ((key_epoch >= 0)),
    CONSTRAINT own_public_shares_own_public_share_check CHECK ((octet_length(own_public_share) = 33))
);

ALTER TABLE ONLY public.own_public_shares
    ADD CONSTRAINT own_public_shares_pkey PRIMARY KEY (account_id, key_epoch);

ALTER TABLE ONLY public.own_public_shares
    ADD CONSTRAINT own_public_shares_material_fkey FOREIGN KEY (account_id, key_epoch) REFERENCES public.key_material(account_id, key_epoch) ON DELETE RESTRICT;

-- The signer process stores and reads the cache; a row is never rewritten
-- or deleted.
GRANT SELECT,INSERT ON TABLE public.own_public_shares TO vks_signer_signer;

-- The self-tests the node adopted for a transfer try: one per try and
-- minimal quorum, with the lifecycle of a ceremony attempt of kind
-- activation. parent_expires_at caps every deadline of the attempt, so a hub
-- cannot keep a share open past it. A self-test goes with its try, at an
-- abort, at the end of the manifest's window or when another try of the same
-- account replaces it, so rows are bounded by the tries the node holds times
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

-- The signer process adopts self-tests, moves them through their lifecycle
-- and marks the live ones lost at a restart; a self-test goes only with its
-- try, by the cascade.
GRANT SELECT,INSERT ON TABLE public.transfer_self_tests TO vks_signer_signer;
GRANT UPDATE(state) ON TABLE public.transfer_self_tests TO vks_signer_signer;
GRANT UPDATE(response_bytes) ON TABLE public.transfer_self_tests TO vks_signer_signer;
GRANT UPDATE(response_hash) ON TABLE public.transfer_self_tests TO vks_signer_signer;
GRANT UPDATE(error_code) ON TABLE public.transfer_self_tests TO vks_signer_signer;
GRANT UPDATE(error_detail) ON TABLE public.transfer_self_tests TO vks_signer_signer;
GRANT UPDATE(started_at) ON TABLE public.transfer_self_tests TO vks_signer_signer;
GRANT UPDATE(ended_at) ON TABLE public.transfer_self_tests TO vks_signer_signer;
GRANT UPDATE(updated_at) ON TABLE public.transfer_self_tests TO vks_signer_signer;

-- How many self-tests the node adopted for an account within the count's own
-- life: the longest window a transfer manifest may have, from the count's
-- first self-test, whatever window the try that took it has. One count per
-- account, so that a try at another key epoch does not start it again. A
-- count outlives the tries it counted, so a hub that replaces tries or gives
-- them short windows does not start it again; the expiry sweep deletes it
-- after its end, and the end is never extended. There is no reference to
-- tries or accounts.
CREATE TABLE public.transfer_self_test_counts (
    account_id uuid NOT NULL,
    key_epoch bigint NOT NULL,
    started integer NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    CONSTRAINT transfer_self_test_counts_key_epoch_check CHECK ((key_epoch >= 1)),
    CONSTRAINT transfer_self_test_counts_started_check CHECK (((started >= 1) AND (started <= 320)))
);

COMMENT ON COLUMN public.transfer_self_test_counts.key_epoch IS 'The key epoch of the try that started the count.';

ALTER TABLE ONLY public.transfer_self_test_counts
    ADD CONSTRAINT transfer_self_test_counts_pkey PRIMARY KEY (account_id);

CREATE INDEX transfer_self_test_counts_expiry_idx ON public.transfer_self_test_counts USING btree (expires_at);

COMMENT ON INDEX public.transfer_self_test_counts_expiry_idx IS 'Serves the sweep that deletes the counts whose window ended, oldest first.';

-- The signer process takes, starts again and sweeps the counts.
GRANT SELECT,INSERT,DELETE ON TABLE public.transfer_self_test_counts TO vks_signer_signer;
GRANT UPDATE(key_epoch) ON TABLE public.transfer_self_test_counts TO vks_signer_signer;
GRANT UPDATE(started) ON TABLE public.transfer_self_test_counts TO vks_signer_signer;
GRANT UPDATE(expires_at) ON TABLE public.transfer_self_test_counts TO vks_signer_signer;
GRANT UPDATE(updated_at) ON TABLE public.transfer_self_test_counts TO vks_signer_signer;
