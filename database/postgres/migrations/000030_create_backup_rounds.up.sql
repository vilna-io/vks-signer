SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- The backup record of one account this node takes part in backing up: the
-- greatest round id it saw, and the newest round it confirmed with that
-- round's target. Rounds of an account are ordered by round_id.
CREATE TABLE public.backup_accounts (
    account_id uuid NOT NULL,
    vault_id uuid NOT NULL,
    greatest_round_id uuid NOT NULL,
    confirmed_round_id uuid,
    confirmed_target text,
    updated_at timestamp with time zone NOT NULL,
    CONSTRAINT backup_accounts_confirmed_shape_check CHECK (((confirmed_round_id IS NULL) = (confirmed_target IS NULL)))
);

ALTER TABLE ONLY public.backup_accounts
    ADD CONSTRAINT backup_accounts_pkey PRIMARY KEY (account_id);

ALTER TABLE ONLY public.backup_accounts
    ADD CONSTRAINT backup_accounts_vault_fkey FOREIGN KEY (vault_id) REFERENCES public.vaults(vault_id) ON DELETE RESTRICT;

-- One backup round of an account: the vault version and the recovery key set
-- it runs under, the account certificate, and how far the node got.
--
-- state says where the round stands for this node:
--   started    the node took part and stored its own signed copy, if it
--              holds the account;
--   attested   the node signed its attestation of the copies it verified;
--   confirmed  the node verified the round's result; result_canonical holds
--              it.
--
-- certificate_file holds the account certificate only for a holder that does
-- not hold the account itself.
CREATE TABLE public.backup_rounds (
    account_id uuid NOT NULL,
    round_id uuid NOT NULL,
    vault_id uuid NOT NULL,
    vault_hash text NOT NULL,
    key_set_hash text NOT NULL,
    certificate_hash text NOT NULL,
    certificate_file bytea,
    state text NOT NULL,
    own_copy_canonical bytea,
    own_copy_signature bytea,
    attestation_canonical bytea,
    attestation_signature bytea,
    result_canonical bytea,
    started_at timestamp with time zone NOT NULL,
    attested_at timestamp with time zone,
    confirmed_at timestamp with time zone,
    CONSTRAINT backup_rounds_vault_hash_check CHECK (((char_length(vault_hash) = 71) AND ("left"(vault_hash, 7) = 'sha256:'::text))),
    CONSTRAINT backup_rounds_key_set_hash_check CHECK (((char_length(key_set_hash) = 71) AND ("left"(key_set_hash, 7) = 'sha256:'::text))),
    CONSTRAINT backup_rounds_certificate_hash_check CHECK (((char_length(certificate_hash) = 71) AND ("left"(certificate_hash, 7) = 'sha256:'::text))),
    CONSTRAINT backup_rounds_certificate_file_check CHECK (((certificate_file IS NULL) OR (octet_length(certificate_file) >= 1))),
    CONSTRAINT backup_rounds_own_copy_canonical_check CHECK (((own_copy_canonical IS NULL) OR ((octet_length(own_copy_canonical) >= 1) AND (octet_length(own_copy_canonical) <= 270336)))),
    CONSTRAINT backup_rounds_own_copy_signature_check CHECK (((own_copy_signature IS NULL) OR (octet_length(own_copy_signature) = 64))),
    CONSTRAINT backup_rounds_attestation_canonical_check CHECK (((attestation_canonical IS NULL) OR ((octet_length(attestation_canonical) >= 1) AND (octet_length(attestation_canonical) <= 2048)))),
    CONSTRAINT backup_rounds_attestation_signature_check CHECK (((attestation_signature IS NULL) OR (octet_length(attestation_signature) = 64))),
    CONSTRAINT backup_rounds_result_canonical_check CHECK (((result_canonical IS NULL) OR ((octet_length(result_canonical) >= 1) AND (octet_length(result_canonical) <= 16384)))),
    CONSTRAINT backup_rounds_state_check CHECK ((state = ANY (ARRAY['started'::text, 'attested'::text, 'confirmed'::text]))),
    CONSTRAINT backup_rounds_own_copy_shape_check CHECK (((own_copy_canonical IS NULL) = (own_copy_signature IS NULL))),
    CONSTRAINT backup_rounds_attestation_shape_check CHECK ((((state = 'started'::text) = (attestation_canonical IS NULL)) AND ((attestation_canonical IS NULL) = (attestation_signature IS NULL)) AND ((attestation_canonical IS NULL) = (attested_at IS NULL)))),
    CONSTRAINT backup_rounds_result_shape_check CHECK ((((state = 'confirmed'::text) = (result_canonical IS NOT NULL)) AND ((result_canonical IS NULL) = (confirmed_at IS NULL))))
);

ALTER TABLE ONLY public.backup_rounds
    ADD CONSTRAINT backup_rounds_pkey PRIMARY KEY (account_id, round_id);

ALTER TABLE ONLY public.backup_rounds
    ADD CONSTRAINT backup_rounds_account_fkey FOREIGN KEY (account_id) REFERENCES public.backup_accounts(account_id) ON DELETE RESTRICT;

CREATE UNIQUE INDEX backup_rounds_one_started_per_account_key ON public.backup_rounds USING btree (account_id) WHERE (state = 'started'::text);

COMMENT ON INDEX public.backup_rounds_one_started_per_account_key IS 'At most one round per account that the node started and has not attested.';

CREATE INDEX backup_rounds_vault_idx ON public.backup_rounds USING btree (vault_id, state);

COMMENT ON INDEX public.backup_rounds_vault_idx IS 'Serves the rounds of one vault by state, for the restorability read.';

-- The recovery key set of a round, one entry per seat: the signer that holds
-- the seat and the issue and public key of its recovery key. The node builds
-- the set itself; the entries go with their round.
CREATE TABLE public.backup_round_keys (
    account_id uuid NOT NULL,
    round_id uuid NOT NULL,
    seat text NOT NULL,
    signer_id uuid NOT NULL,
    issue bigint NOT NULL,
    public_key bytea NOT NULL,
    CONSTRAINT backup_round_keys_issue_check CHECK ((issue >= 1)),
    CONSTRAINT backup_round_keys_public_key_check CHECK (((octet_length(public_key) >= 1) AND (octet_length(public_key) <= 1024)))
);

ALTER TABLE ONLY public.backup_round_keys
    ADD CONSTRAINT backup_round_keys_pkey PRIMARY KEY (account_id, round_id, seat);

ALTER TABLE ONLY public.backup_round_keys
    ADD CONSTRAINT backup_round_keys_round_fkey FOREIGN KEY (account_id, round_id) REFERENCES public.backup_rounds(account_id, round_id) ON DELETE CASCADE;

-- The signer process records accounts and rounds, moves a round forward and
-- deletes the rounds it no longer needs. The API reads the accounts, the key
-- sets and the round columns restorability is computed from: never the
-- node's own copy, an attestation or a result.
GRANT SELECT, INSERT ON TABLE public.backup_accounts TO vks_signer_signer;
GRANT UPDATE (greatest_round_id, confirmed_round_id, confirmed_target, updated_at) ON TABLE public.backup_accounts TO vks_signer_signer;
GRANT SELECT, INSERT, DELETE ON TABLE public.backup_rounds TO vks_signer_signer;
GRANT UPDATE (state, attestation_canonical, attestation_signature, attested_at, result_canonical, confirmed_at) ON TABLE public.backup_rounds TO vks_signer_signer;
GRANT SELECT, INSERT, DELETE ON TABLE public.backup_round_keys TO vks_signer_signer;
GRANT SELECT ON TABLE public.backup_accounts TO vks_signer_api;
GRANT SELECT (account_id, round_id, vault_id, vault_hash, key_set_hash, certificate_hash, certificate_file, state) ON TABLE public.backup_rounds TO vks_signer_api;
GRANT SELECT ON TABLE public.backup_round_keys TO vks_signer_api;
