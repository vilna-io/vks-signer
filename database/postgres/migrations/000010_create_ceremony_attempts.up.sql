SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- The key generation, activation, signing and change-of-access runs the node
-- adopted for an account epoch: the request it adopted, and the response or
-- the error it ended with, under the lifecycle the shape check spells out.
-- The self-tests of a change are activation runs at the change's key epoch.
CREATE TABLE public.ceremony_attempts (
    attempt_id uuid NOT NULL,
    account_id uuid NOT NULL,
    key_epoch bigint NOT NULL,
    kind text NOT NULL,
    state text NOT NULL,
    request_bytes bytea NOT NULL,
    request_hash text NOT NULL,
    response_bytes bytea,
    response_hash text,
    error_code text,
    error_detail text,
    expires_at timestamp with time zone NOT NULL,
    started_at timestamp with time zone,
    ended_at timestamp with time zone,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    CONSTRAINT ceremony_attempts_key_epoch_check CHECK ((key_epoch >= 0)),
    CONSTRAINT ceremony_attempts_kind_check CHECK ((kind = ANY (ARRAY['dkg'::text, 'activation'::text, 'signing'::text, 'change'::text]))),
    CONSTRAINT ceremony_attempts_lifecycle_shape_check CHECK ((
CASE state
    WHEN 'pending'::text THEN ((started_at IS NULL) AND (ended_at IS NULL) AND (response_bytes IS NULL) AND (response_hash IS NULL) AND (error_code IS NULL) AND (error_detail IS NULL))
    WHEN 'running'::text THEN ((started_at IS NOT NULL) AND (ended_at IS NULL) AND (response_bytes IS NULL) AND (response_hash IS NULL) AND (error_code IS NULL) AND (error_detail IS NULL))
    WHEN 'succeeded'::text THEN ((started_at IS NOT NULL) AND (ended_at IS NOT NULL) AND (error_code IS NULL) AND (error_detail IS NULL) AND (((octet_length(response_bytes) > 0) AND (response_hash IS NOT NULL)) OR ((kind = 'signing'::text) AND (response_bytes IS NULL) AND (response_hash IS NULL))))
    WHEN 'failed'::text THEN ((started_at IS NOT NULL) AND (ended_at IS NOT NULL) AND (response_bytes IS NULL) AND (response_hash IS NULL) AND (char_length(error_code) > 0))
    WHEN 'native_state_lost'::text THEN ((started_at IS NOT NULL) AND (ended_at IS NOT NULL) AND (response_bytes IS NULL) AND (response_hash IS NULL) AND (char_length(error_code) > 0))
    WHEN 'expired'::text THEN ((ended_at IS NOT NULL) AND (response_bytes IS NULL) AND (response_hash IS NULL) AND (char_length(error_code) > 0))
    ELSE false
END IS TRUE)),
    CONSTRAINT ceremony_attempts_request_bytes_check CHECK ((octet_length(request_bytes) > 0)),
    CONSTRAINT ceremony_attempts_request_hash_check CHECK (((char_length(request_hash) = 71) AND ("left"(request_hash, 7) = 'sha256:'::text))),
    CONSTRAINT ceremony_attempts_response_hash_check CHECK (((response_hash IS NULL) OR ((char_length(response_hash) = 71) AND ("left"(response_hash, 7) = 'sha256:'::text)))),
    CONSTRAINT ceremony_attempts_state_check CHECK ((state = ANY (ARRAY['pending'::text, 'running'::text, 'succeeded'::text, 'failed'::text, 'expired'::text, 'native_state_lost'::text])))
);

ALTER TABLE ONLY public.ceremony_attempts
    ADD CONSTRAINT ceremony_attempts_adoption_identity_key UNIQUE (attempt_id, account_id, key_epoch, kind);

ALTER TABLE ONLY public.ceremony_attempts
    ADD CONSTRAINT ceremony_attempts_pkey PRIMARY KEY (attempt_id);

ALTER TABLE ONLY public.ceremony_attempts
    ADD CONSTRAINT ceremony_attempts_epoch_identity_fkey FOREIGN KEY (account_id, key_epoch) REFERENCES public.account_epochs(account_id, key_epoch) ON DELETE RESTRICT;

CREATE INDEX ceremony_attempts_due_idx ON public.ceremony_attempts USING btree (expires_at, attempt_id) WHERE (state = ANY (ARRAY['pending'::text, 'running'::text]));

COMMENT ON INDEX public.ceremony_attempts_due_idx IS 'Serves deterministic selection of incomplete attempts that have become due.';

CREATE INDEX ceremony_attempts_epoch_identity_fkey_idx ON public.ceremony_attempts USING btree (account_id, key_epoch);

COMMENT ON INDEX public.ceremony_attempts_epoch_identity_fkey_idx IS 'Supports full immutable epoch-identity lookup and parent-row maintenance.';

CREATE UNIQUE INDEX ceremony_attempts_one_live_per_epoch_kind ON public.ceremony_attempts USING btree (account_id, key_epoch, kind) WHERE ((state = ANY (ARRAY['pending'::text, 'running'::text])) AND (kind = ANY (ARRAY['dkg'::text, 'activation'::text])));

COMMENT ON INDEX public.ceremony_attempts_one_live_per_epoch_kind IS 'Enforces one live key-generation or activation attempt per account epoch.';

CREATE UNIQUE INDEX ceremony_attempts_one_live_change_per_account_key ON public.ceremony_attempts USING btree (account_id) WHERE ((kind = 'change'::text) AND (state = ANY (ARRAY['pending'::text, 'running'::text])));

COMMENT ON INDEX public.ceremony_attempts_one_live_change_per_account_key IS 'Enforces one live change-of-access run per account, whatever its key epoch.';

GRANT SELECT ON TABLE public.ceremony_attempts TO vks_signer_api;
GRANT SELECT,INSERT ON TABLE public.ceremony_attempts TO vks_signer_signer;
GRANT UPDATE(state) ON TABLE public.ceremony_attempts TO vks_signer_signer;
GRANT UPDATE(response_bytes) ON TABLE public.ceremony_attempts TO vks_signer_signer;
GRANT UPDATE(response_hash) ON TABLE public.ceremony_attempts TO vks_signer_signer;
GRANT UPDATE(error_code) ON TABLE public.ceremony_attempts TO vks_signer_signer;
GRANT UPDATE(error_detail) ON TABLE public.ceremony_attempts TO vks_signer_signer;
GRANT UPDATE(started_at) ON TABLE public.ceremony_attempts TO vks_signer_signer;
GRANT UPDATE(ended_at) ON TABLE public.ceremony_attempts TO vks_signer_signer;
GRANT UPDATE(updated_at) ON TABLE public.ceremony_attempts TO vks_signer_signer;
