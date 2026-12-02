SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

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

CREATE UNIQUE INDEX key_material_one_active_per_account_key ON public.key_material USING btree (account_id) WHERE (state = 'active'::text);

COMMENT ON INDEX public.key_material_one_active_per_account_key IS 'Enforces at most one active sealed key share for an account.';

ALTER TABLE ONLY public.key_material
    ADD CONSTRAINT key_material_epoch_fkey FOREIGN KEY (account_id, key_epoch) REFERENCES public.account_epochs(account_id, key_epoch) ON DELETE RESTRICT;

GRANT SELECT,INSERT ON TABLE public.key_material TO vks_signer_signer;

GRANT UPDATE(state) ON TABLE public.key_material TO vks_signer_signer;

GRANT UPDATE(updated_at) ON TABLE public.key_material TO vks_signer_signer;
