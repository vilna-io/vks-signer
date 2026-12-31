SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- The accounts of this node's vaults: one row per account, with its address
-- format, chain family and suite, the key epoch it signs at, its manifest
-- and, once active, its public key, address and active certificate.
CREATE TABLE public.accounts (
    account_id uuid NOT NULL,
    vault_id uuid NOT NULL,
    address_format text NOT NULL,
    chain_family text NOT NULL,
    suite text NOT NULL,
    key_epoch bigint NOT NULL,
    state text NOT NULL,
    manifest_canonical bytea NOT NULL,
    account_manifest_hash text NOT NULL,
    public_key bytea,
    address text,
    active_certificate_hash text,
    failure_code text,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    CONSTRAINT accounts_account_manifest_hash_check CHECK ((account_manifest_hash ~ '^[0-9a-f]{64}$'::text)),
    CONSTRAINT accounts_active_projection_check CHECK ((((state = 'active'::text) AND (public_key IS NOT NULL) AND (address IS NOT NULL) AND (active_certificate_hash IS NOT NULL)) OR (state <> 'active'::text))),
    CONSTRAINT accounts_key_epoch_check CHECK ((key_epoch >= 0)),
    CONSTRAINT accounts_public_key_check CHECK (((public_key IS NULL) OR (octet_length(public_key) > 0))),
    CONSTRAINT accounts_state_check CHECK ((state = ANY (ARRAY['provisioning'::text, 'active'::text, 'failed'::text])))
);

COMMENT ON COLUMN public.accounts.key_epoch IS 'Read by account_id; written at activation and by the switch to a later certificate of the account. No separate index is needed: process roles cannot delete or change account epoch identities.';

COMMENT ON COLUMN public.accounts.active_certificate_hash IS 'Read by account_id; written at activation and by the switch. No separate index is needed: process roles cannot delete an account certificate or change the account, key epoch or hash of one.';

ALTER TABLE ONLY public.accounts
    ADD CONSTRAINT accounts_pkey PRIMARY KEY (account_id);

ALTER TABLE ONLY public.accounts
    ADD CONSTRAINT accounts_vault_id_fkey FOREIGN KEY (vault_id) REFERENCES public.vaults(vault_id);

CREATE UNIQUE INDEX accounts_one_provisioning_per_vault_key ON public.accounts USING btree (vault_id) WHERE ((state = 'provisioning'::text) AND (key_epoch = 0));

COMMENT ON INDEX public.accounts_one_provisioning_per_vault_key IS 'Enforces one unfinished key generation per vault: the signer runs one key generation per vault at a time. An account the node is becoming a holder of through a change of access is provisioning above key epoch zero and is not counted.';

CREATE INDEX accounts_page_idx ON public.accounts USING btree (created_at DESC, account_id DESC);

COMMENT ON INDEX public.accounts_page_idx IS 'Serves deterministic manager account pages ordered by creation time and identifier.';

CREATE INDEX accounts_vault_live_idx ON public.accounts USING btree (vault_id, account_id) WHERE (state = ANY (ARRAY['provisioning'::text, 'active'::text]));

COMMENT ON INDEX public.accounts_vault_live_idx IS 'Serves the provisioning and active accounts of one vault, by account.';

GRANT SELECT ON TABLE public.accounts TO vks_signer_api;
GRANT SELECT,INSERT ON TABLE public.accounts TO vks_signer_signer;
GRANT UPDATE(key_epoch) ON TABLE public.accounts TO vks_signer_signer;
GRANT UPDATE(state) ON TABLE public.accounts TO vks_signer_signer;
GRANT UPDATE(manifest_canonical) ON TABLE public.accounts TO vks_signer_signer;
GRANT UPDATE(account_manifest_hash) ON TABLE public.accounts TO vks_signer_signer;
GRANT UPDATE(public_key) ON TABLE public.accounts TO vks_signer_signer;
GRANT UPDATE(address) ON TABLE public.accounts TO vks_signer_signer;
GRANT UPDATE(active_certificate_hash) ON TABLE public.accounts TO vks_signer_signer;
GRANT UPDATE(failure_code) ON TABLE public.accounts TO vks_signer_signer;
GRANT UPDATE(updated_at) ON TABLE public.accounts TO vks_signer_signer;

-- The protocol epochs of an account's key: at most one is active.
CREATE TABLE public.account_epochs (
    account_id uuid NOT NULL,
    key_epoch bigint NOT NULL,
    state text NOT NULL,
    failure_code text,
    failure_detail text,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    CONSTRAINT account_epochs_failure_shape_check CHECK ((((state = ANY (ARRAY['failed'::text, 'quarantined'::text])) AND (failure_code IS NOT NULL)) OR ((state <> ALL (ARRAY['failed'::text, 'quarantined'::text])) AND (failure_code IS NULL) AND (failure_detail IS NULL)))),
    CONSTRAINT account_epochs_key_epoch_check CHECK ((key_epoch >= 0)),
    CONSTRAINT account_epochs_state_check CHECK ((state = ANY (ARRAY['preparing'::text, 'material_pending'::text, 'attested'::text, 'self_tested'::text, 'active'::text, 'retired'::text, 'failed'::text, 'quarantined'::text])))
);

ALTER TABLE ONLY public.account_epochs
    ADD CONSTRAINT account_epochs_pkey PRIMARY KEY (account_id, key_epoch);

ALTER TABLE ONLY public.account_epochs
    ADD CONSTRAINT account_epochs_account_fkey FOREIGN KEY (account_id) REFERENCES public.accounts(account_id) ON DELETE RESTRICT;

CREATE UNIQUE INDEX account_epochs_one_active_per_account_key ON public.account_epochs USING btree (account_id) WHERE (state = 'active'::text);

COMMENT ON INDEX public.account_epochs_one_active_per_account_key IS 'Enforces at most one active protocol epoch for an account.';

GRANT SELECT ON TABLE public.account_epochs TO vks_signer_api;
GRANT SELECT,INSERT ON TABLE public.account_epochs TO vks_signer_signer;
GRANT UPDATE(state) ON TABLE public.account_epochs TO vks_signer_signer;
GRANT UPDATE(failure_code) ON TABLE public.account_epochs TO vks_signer_signer;
GRANT UPDATE(failure_detail) ON TABLE public.account_epochs TO vks_signer_signer;
GRANT UPDATE(updated_at) ON TABLE public.account_epochs TO vks_signer_signer;

-- Every key share the node holds of an account, one per key epoch, sealed
-- under the master key with the suite it is sealed under: the share a run
-- produced and the node has not accepted yet (pending, at most one per
-- account), the shares it accepted above the active one (accepted), the
-- share it signs with (active, at most one per account) and the shares it
-- cannot trust (quarantined). attempt_id is the run that produced the share
-- and own_public_share the public part of it, whose encoding is the key
-- profile's. A share is erased by deleting its row.
CREATE TABLE public.key_material (
    account_id uuid NOT NULL,
    key_epoch bigint NOT NULL,
    state text NOT NULL,
    attempt_id uuid NOT NULL,
    sealed_bytes bytea NOT NULL,
    sealed_hash text NOT NULL,
    public_key bytea NOT NULL,
    own_public_share bytea NOT NULL,
    suite text NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    CONSTRAINT key_material_own_public_share_check CHECK ((octet_length(own_public_share) > 0)),
    CONSTRAINT key_material_public_key_check CHECK ((octet_length(public_key) > 0)),
    CONSTRAINT key_material_sealed_bytes_check CHECK ((octet_length(sealed_bytes) > 0)),
    CONSTRAINT key_material_sealed_hash_check CHECK (((char_length(sealed_hash) = 71) AND ("left"(sealed_hash, 7) = 'sha256:'::text))),
    CONSTRAINT key_material_state_check CHECK ((state = ANY (ARRAY['pending'::text, 'accepted'::text, 'active'::text, 'quarantined'::text]))),
    CONSTRAINT key_material_suite_check CHECK ((char_length(suite) > 0))
);

ALTER TABLE ONLY public.key_material
    ADD CONSTRAINT key_material_pkey PRIMARY KEY (account_id, key_epoch);

ALTER TABLE ONLY public.key_material
    ADD CONSTRAINT key_material_epoch_fkey FOREIGN KEY (account_id, key_epoch) REFERENCES public.account_epochs(account_id, key_epoch) ON DELETE RESTRICT;

CREATE UNIQUE INDEX key_material_one_active_per_account_key ON public.key_material USING btree (account_id) WHERE (state = 'active'::text);

COMMENT ON INDEX public.key_material_one_active_per_account_key IS 'Enforces at most one active sealed key share for an account.';

CREATE UNIQUE INDEX key_material_one_pending_per_account_key ON public.key_material USING btree (account_id) WHERE (state = 'pending'::text);

COMMENT ON INDEX public.key_material_one_pending_per_account_key IS 'Enforces at most one pending sealed key share for an account: a new admission erases the pending one first.';

-- The signer process stores, reads and moves shares and erases them. It is
-- the one table either runtime role may delete from. The API role has no
-- grant on it.
GRANT SELECT,INSERT,DELETE ON TABLE public.key_material TO vks_signer_signer;
GRANT UPDATE(state) ON TABLE public.key_material TO vks_signer_signer;
GRANT UPDATE(updated_at) ON TABLE public.key_material TO vks_signer_signer;

-- The certificates of the node's accounts, one row per account and key
-- epoch: the certificate hash with the vault version it stands in, the
-- node's own signed acceptance of it, the final certificate file once the
-- node holds it, and the node's signed statement that it stored that file.
-- A node that holds no seat in a final, or a new holder that stores the base
-- it starts from, holds no acceptance of it. There is no reference to
-- account_epochs: a new holder stores a base before it holds an account row.
-- No runtime role deletes a row.
CREATE TABLE public.account_certificates (
    account_id uuid NOT NULL,
    key_epoch bigint NOT NULL,
    vault_id uuid NOT NULL,
    vault_hash text NOT NULL,
    certificate_hash text NOT NULL,
    certificate_file bytea,
    acceptance_bytes bytea,
    acceptance_hash text,
    stored_canonical bytea,
    stored_signature bytea,
    accepted_at timestamp with time zone,
    stored_at timestamp with time zone,
    CONSTRAINT account_certificates_acceptance_bytes_check CHECK (((octet_length(acceptance_bytes) >= 1) AND (octet_length(acceptance_bytes) <= 2048))),
    CONSTRAINT account_certificates_acceptance_hash_check CHECK (((char_length(acceptance_hash) = 71) AND ("left"(acceptance_hash, 7) = 'sha256:'::text))),
    CONSTRAINT account_certificates_acceptance_shape_check CHECK ((((acceptance_bytes IS NULL) AND (acceptance_hash IS NULL) AND (accepted_at IS NULL)) OR ((acceptance_bytes IS NOT NULL) AND (acceptance_hash IS NOT NULL) AND (accepted_at IS NOT NULL)))),
    CONSTRAINT account_certificates_certificate_file_check CHECK ((octet_length(certificate_file) >= 1)),
    CONSTRAINT account_certificates_certificate_hash_check CHECK (((char_length(certificate_hash) = 71) AND ("left"(certificate_hash, 7) = 'sha256:'::text))),
    CONSTRAINT account_certificates_file_shape_check CHECK ((((certificate_file IS NULL) AND (stored_at IS NULL)) OR ((certificate_file IS NOT NULL) AND (stored_at IS NOT NULL)))),
    CONSTRAINT account_certificates_key_epoch_check CHECK ((key_epoch >= 0)),
    CONSTRAINT account_certificates_stored_canonical_check CHECK ((octet_length(stored_canonical) = 134)),
    CONSTRAINT account_certificates_stored_shape_check CHECK ((((stored_canonical IS NULL) AND (stored_signature IS NULL)) OR ((stored_canonical IS NOT NULL) AND (stored_signature IS NOT NULL) AND (certificate_file IS NOT NULL)))),
    CONSTRAINT account_certificates_stored_signature_check CHECK ((octet_length(stored_signature) = 64)),
    CONSTRAINT account_certificates_vault_hash_check CHECK (((char_length(vault_hash) = 71) AND ("left"(vault_hash, 7) = 'sha256:'::text)))
);

ALTER TABLE ONLY public.account_certificates
    ADD CONSTRAINT account_certificates_certificate_hash_key UNIQUE (certificate_hash);

ALTER TABLE ONLY public.account_certificates
    ADD CONSTRAINT account_certificates_identity_key UNIQUE (account_id, key_epoch, certificate_hash);

ALTER TABLE ONLY public.account_certificates
    ADD CONSTRAINT account_certificates_pkey PRIMARY KEY (account_id, key_epoch);

ALTER TABLE ONLY public.account_certificates
    ADD CONSTRAINT account_certificates_vault_fkey FOREIGN KEY (vault_id) REFERENCES public.vaults(vault_id) ON DELETE RESTRICT;

-- The signer process stores an acceptance or a final once and sets the file
-- and the stored statement on a row that holds neither; it never moves a row
-- to another account, key epoch, vault or certificate. The API role reads
-- the rows: none of them is secret.
GRANT SELECT ON TABLE public.account_certificates TO vks_signer_api;
GRANT SELECT,INSERT ON TABLE public.account_certificates TO vks_signer_signer;
GRANT UPDATE(certificate_file) ON TABLE public.account_certificates TO vks_signer_signer;
GRANT UPDATE(stored_canonical) ON TABLE public.account_certificates TO vks_signer_signer;
GRANT UPDATE(stored_signature) ON TABLE public.account_certificates TO vks_signer_signer;
GRANT UPDATE(stored_at) ON TABLE public.account_certificates TO vks_signer_signer;

-- An account references its active epoch and certificate, and the epoch
-- references the account. An account is born with its first epoch in one
-- unit, and the switch moves the row onto a certificate the same unit
-- stores, so both references are checked at commit.
ALTER TABLE ONLY public.accounts
    ADD CONSTRAINT accounts_active_certificate_fkey FOREIGN KEY (account_id, key_epoch, active_certificate_hash) REFERENCES public.account_certificates(account_id, key_epoch, certificate_hash) ON DELETE RESTRICT DEFERRABLE INITIALLY DEFERRED;

ALTER TABLE ONLY public.accounts
    ADD CONSTRAINT accounts_active_epoch_fkey FOREIGN KEY (account_id, key_epoch) REFERENCES public.account_epochs(account_id, key_epoch) ON DELETE RESTRICT DEFERRABLE INITIALLY DEFERRED;
