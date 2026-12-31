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

COMMENT ON COLUMN public.accounts.active_certificate_hash IS 'Read by account_id; written at activation and by the switch. No separate index is needed: account certificates are append-only and process roles cannot update or delete them.';

ALTER TABLE ONLY public.accounts
    ADD CONSTRAINT accounts_pkey PRIMARY KEY (account_id);

ALTER TABLE ONLY public.accounts
    ADD CONSTRAINT accounts_vault_id_fkey FOREIGN KEY (vault_id) REFERENCES public.vaults(vault_id);

CREATE UNIQUE INDEX accounts_one_provisioning_per_vault_key ON public.accounts USING btree (vault_id) WHERE (state = 'provisioning'::text);

COMMENT ON INDEX public.accounts_one_provisioning_per_vault_key IS 'Enforces one unfinished account per vault: the signer runs one key generation per vault at a time.';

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

-- The node's key share of an account at each key epoch, sealed under the
-- master key with the suite and backend version it is sealed under: at most
-- one is active.
CREATE TABLE public.key_material (
    account_id uuid NOT NULL,
    key_epoch bigint NOT NULL,
    state text NOT NULL,
    sealed_bytes bytea NOT NULL,
    sealed_hash text NOT NULL,
    public_key bytea NOT NULL,
    suite text NOT NULL,
    backend_version text NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    CONSTRAINT key_material_backend_version_check CHECK ((char_length(backend_version) > 0)),
    CONSTRAINT key_material_public_key_check CHECK ((octet_length(public_key) > 0)),
    CONSTRAINT key_material_sealed_bytes_check CHECK ((octet_length(sealed_bytes) > 0)),
    CONSTRAINT key_material_sealed_hash_check CHECK (((char_length(sealed_hash) = 71) AND ("left"(sealed_hash, 7) = 'sha256:'::text))),
    CONSTRAINT key_material_state_check CHECK ((state = ANY (ARRAY['pending'::text, 'active'::text, 'retired'::text, 'quarantined'::text, 'abandoned'::text]))),
    CONSTRAINT key_material_suite_check CHECK ((char_length(suite) > 0))
);

ALTER TABLE ONLY public.key_material
    ADD CONSTRAINT key_material_pkey PRIMARY KEY (account_id, key_epoch);

ALTER TABLE ONLY public.key_material
    ADD CONSTRAINT key_material_epoch_fkey FOREIGN KEY (account_id, key_epoch) REFERENCES public.account_epochs(account_id, key_epoch) ON DELETE RESTRICT;

CREATE UNIQUE INDEX key_material_one_active_per_account_key ON public.key_material USING btree (account_id) WHERE (state = 'active'::text);

COMMENT ON INDEX public.key_material_one_active_per_account_key IS 'Enforces at most one active sealed key share for an account.';

GRANT SELECT,INSERT ON TABLE public.key_material TO vks_signer_signer;
GRANT UPDATE(state) ON TABLE public.key_material TO vks_signer_signer;
GRANT UPDATE(updated_at) ON TABLE public.key_material TO vks_signer_signer;

-- The account certificates the node stored, one per account and key epoch,
-- with the node's signed acceptance of each. Rows are never changed or
-- deleted by a runtime role.
CREATE TABLE public.account_certificates (
    account_id uuid NOT NULL,
    key_epoch bigint NOT NULL,
    certificate_bytes bytea NOT NULL,
    certificate_hash text NOT NULL,
    acceptance_bytes bytea NOT NULL,
    acceptance_hash text NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    CONSTRAINT account_certificates_acceptance_bytes_check CHECK ((octet_length(acceptance_bytes) > 0)),
    CONSTRAINT account_certificates_acceptance_hash_check CHECK (((char_length(acceptance_hash) = 71) AND ("left"(acceptance_hash, 7) = 'sha256:'::text))),
    CONSTRAINT account_certificates_certificate_bytes_check CHECK ((octet_length(certificate_bytes) > 0)),
    CONSTRAINT account_certificates_certificate_hash_check CHECK (((char_length(certificate_hash) = 71) AND ("left"(certificate_hash, 7) = 'sha256:'::text)))
);

ALTER TABLE ONLY public.account_certificates
    ADD CONSTRAINT account_certificates_identity_key UNIQUE (account_id, key_epoch, certificate_hash);

ALTER TABLE ONLY public.account_certificates
    ADD CONSTRAINT account_certificates_pkey PRIMARY KEY (account_id, key_epoch);

ALTER TABLE ONLY public.account_certificates
    ADD CONSTRAINT account_certificates_epoch_fkey FOREIGN KEY (account_id, key_epoch) REFERENCES public.account_epochs(account_id, key_epoch) ON DELETE RESTRICT;

GRANT SELECT ON TABLE public.account_certificates TO vks_signer_api;
GRANT SELECT,INSERT ON TABLE public.account_certificates TO vks_signer_signer;

-- An account references its active epoch and certificate, whose rows
-- reference the account's epoch, and the epoch's the account. A seat's new
-- holder inserts its account row active before the row of the certificate it
-- stands on, so both references are checked at commit.
ALTER TABLE ONLY public.accounts
    ADD CONSTRAINT accounts_active_certificate_fkey FOREIGN KEY (account_id, key_epoch, active_certificate_hash) REFERENCES public.account_certificates(account_id, key_epoch, certificate_hash) ON DELETE RESTRICT DEFERRABLE INITIALLY DEFERRED;

ALTER TABLE ONLY public.accounts
    ADD CONSTRAINT accounts_active_epoch_fkey FOREIGN KEY (account_id, key_epoch) REFERENCES public.account_epochs(account_id, key_epoch) ON DELETE RESTRICT DEFERRABLE INITIALLY DEFERRED;
