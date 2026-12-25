SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- The transfers of accounts' keys to a later version of their vault that the
-- node admitted: one try per account and key epoch, with the attempt and the
-- manifest it was admitted with, the target version, the base certificate it
-- starts from, the node's role and own seat, and the end of the manifest's
-- window, at which it is deleted. A try of role new carries the restore
-- attestation the node signed for it, once it signed one. There is no
-- reference to accounts: a new holder has no account row of the account.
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
    attestation_canonical bytea,
    attestation_signature bytea,
    attested_at timestamp with time zone,
    CONSTRAINT transfer_tries_key_epoch_check CHECK ((key_epoch >= 1)),
    CONSTRAINT transfer_tries_manifest_canonical_check CHECK (((octet_length(manifest_canonical) >= 1) AND (octet_length(manifest_canonical) <= 2048))),
    CONSTRAINT transfer_tries_manifest_hash_check CHECK (((char_length(manifest_hash) = 71) AND ("left"(manifest_hash, 7) = 'sha256:'::text))),
    CONSTRAINT transfer_tries_target_vault_hash_check CHECK (((char_length(target_vault_hash) = 71) AND ("left"(target_vault_hash, 7) = 'sha256:'::text))),
    CONSTRAINT transfer_tries_base_certificate_hash_check CHECK (((char_length(base_certificate_hash) = 71) AND ("left"(base_certificate_hash, 7) = 'sha256:'::text))),
    CONSTRAINT transfer_tries_base_key_epoch_check CHECK (((base_key_epoch >= 0) AND (base_key_epoch < key_epoch))),
    CONSTRAINT transfer_tries_role_check CHECK ((role = ANY (ARRAY['kept'::text, 'new'::text]))),
    CONSTRAINT transfer_tries_own_seat_check CHECK (((char_length(own_seat) >= 1) AND (char_length(own_seat) <= 256))),
    CONSTRAINT transfer_tries_attestation_canonical_check CHECK ((octet_length(attestation_canonical) <= 2048)),
    CONSTRAINT transfer_tries_attestation_signature_check CHECK ((octet_length(attestation_signature) = 64)),
    CONSTRAINT transfer_tries_attestation_shape_check CHECK ((((attestation_canonical IS NULL) AND (attestation_signature IS NULL) AND (attested_at IS NULL)) OR ((attestation_canonical IS NOT NULL) AND (attestation_signature IS NOT NULL) AND (attested_at IS NOT NULL) AND (role = 'new'::text))))
);

ALTER TABLE ONLY public.transfer_tries
    ADD CONSTRAINT transfer_tries_pkey PRIMARY KEY (account_id, key_epoch);

ALTER TABLE ONLY public.transfer_tries
    ADD CONSTRAINT transfer_tries_attempt_id_key UNIQUE (attempt_id);

ALTER TABLE ONLY public.transfer_tries
    ADD CONSTRAINT transfer_tries_attempt_key UNIQUE (account_id, key_epoch, attempt_id);

ALTER TABLE ONLY public.transfer_tries
    ADD CONSTRAINT transfer_tries_vault_fkey FOREIGN KEY (vault_id) REFERENCES public.vaults(vault_id) ON DELETE RESTRICT;

CREATE INDEX transfer_tries_expiry_idx ON public.transfer_tries USING btree (expires_at);

COMMENT ON INDEX public.transfer_tries_expiry_idx IS 'Serves the sweep that deletes the tries whose manifest window ended, oldest first.';

-- The node's answers to requests for one seat of a try, as the seat's
-- issuer: the signed restore part made from the copy with backup_hash, or a
-- signed refusal, with refusal naming why. One answer per try and seat; the
-- answers go with their try. An answer is stored only for a seat of the
-- node's own target version, so a try holds at most one row per seat of
-- that version: a request for any other seat is refused unstored.
CREATE TABLE public.transfer_answers (
    account_id uuid NOT NULL,
    key_epoch bigint NOT NULL,
    attempt_id uuid NOT NULL,
    seat text NOT NULL,
    backup_hash text NOT NULL,
    refusal text,
    part_canonical bytea NOT NULL,
    part_signature bytea NOT NULL,
    stored_at timestamp with time zone NOT NULL,
    CONSTRAINT transfer_answers_seat_check CHECK (((char_length(seat) >= 1) AND (char_length(seat) <= 256))),
    CONSTRAINT transfer_answers_backup_hash_check CHECK (((char_length(backup_hash) = 71) AND ("left"(backup_hash, 7) = 'sha256:'::text))),
    CONSTRAINT transfer_answers_refusal_check CHECK ((refusal = ANY (ARRAY['version_not_current'::text, 'no_seat'::text, 'holder_unchanged'::text, 'holder_not_eligible'::text, 'copy_unknown'::text, 'copy_mismatch'::text, 'not_a_leaf'::text]))),
    CONSTRAINT transfer_answers_part_canonical_check CHECK (((octet_length(part_canonical) >= 1) AND (octet_length(part_canonical) <= 8192))),
    CONSTRAINT transfer_answers_part_signature_check CHECK ((octet_length(part_signature) = 64))
);

ALTER TABLE ONLY public.transfer_answers
    ADD CONSTRAINT transfer_answers_pkey PRIMARY KEY (account_id, key_epoch, seat);

ALTER TABLE ONLY public.transfer_answers
    ADD CONSTRAINT transfer_answers_try_fkey FOREIGN KEY (account_id, key_epoch, attempt_id) REFERENCES public.transfer_tries(account_id, key_epoch, attempt_id) ON DELETE CASCADE;

-- The events the node appends once per fact, whatever the hub redelivers,
-- are found by their type and payload hash. The index is partial so that it
-- covers only those events and its build stays short on a long chain.
CREATE INDEX audit_events_transfer_payload_idx ON public.audit_events USING btree (event_type, event_payload_hash) WHERE (event_type = ANY (ARRAY['restore_part_issued'::text, 'share_restored'::text, 'account_refused_max_accounts'::text]));

COMMENT ON INDEX public.audit_events_transfer_payload_idx IS 'Serves the once-per-fact lookup of the restore_part_issued, share_restored and account_refused_max_accounts events by type and payload hash.';

-- The signer process admits, replaces, aborts and sweeps tries, signs a
-- try's attestation once and clears it, and stores and reads the answers.
-- An answer is never deleted on its own: it goes with its try, by the
-- cascade. The API role has no grant on the tables; the management API
-- shows a transfer only through the audit events it lists.
GRANT SELECT, INSERT, DELETE ON TABLE public.transfer_tries TO vks_signer_signer;
GRANT UPDATE (attestation_canonical, attestation_signature, attested_at) ON TABLE public.transfer_tries TO vks_signer_signer;
GRANT SELECT, INSERT ON TABLE public.transfer_answers TO vks_signer_signer;
