SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

CREATE TABLE public.accounts (
    account_id uuid NOT NULL,
    vault_id uuid NOT NULL,
    address_format text NOT NULL,
    chain_family text NOT NULL,
    suite text NOT NULL,
    key_epoch bigint DEFAULT 0 NOT NULL,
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

COMMENT ON COLUMN public.accounts.key_epoch IS 'Read by account_id and updated during activation. No separate index is needed: process roles cannot delete or change account epoch identities.';

COMMENT ON COLUMN public.accounts.active_certificate_hash IS 'Read by account_id and updated during activation. No separate index is needed: account certificates are append-only and process roles cannot update or delete them.';

ALTER TABLE ONLY public.accounts
    ADD CONSTRAINT accounts_pkey PRIMARY KEY (account_id);

CREATE UNIQUE INDEX accounts_one_provisioning_per_vault_key ON public.accounts USING btree (vault_id) WHERE (state = 'provisioning'::text);

COMMENT ON INDEX public.accounts_one_provisioning_per_vault_key IS 'Enforces one unfinished account per vault: the signer runs one key generation per vault at a time.';

CREATE INDEX accounts_page_idx ON public.accounts USING btree (created_at DESC, account_id DESC);

COMMENT ON INDEX public.accounts_page_idx IS 'Serves deterministic manager account pages ordered by creation time and identifier.';

ALTER TABLE ONLY public.accounts
    ADD CONSTRAINT accounts_vault_id_fkey FOREIGN KEY (vault_id) REFERENCES public.vaults(vault_id);

GRANT SELECT ON TABLE public.accounts TO vks_signer_api;
GRANT SELECT,INSERT ON TABLE public.accounts TO vks_signer_signer;

GRANT UPDATE(key_epoch) ON TABLE public.accounts TO vks_signer_signer;

GRANT UPDATE(state) ON TABLE public.accounts TO vks_signer_signer;

GRANT UPDATE(public_key) ON TABLE public.accounts TO vks_signer_signer;

GRANT UPDATE(address) ON TABLE public.accounts TO vks_signer_signer;

GRANT UPDATE(active_certificate_hash) ON TABLE public.accounts TO vks_signer_signer;

GRANT UPDATE(failure_code) ON TABLE public.accounts TO vks_signer_signer;

GRANT UPDATE(updated_at) ON TABLE public.accounts TO vks_signer_signer;
