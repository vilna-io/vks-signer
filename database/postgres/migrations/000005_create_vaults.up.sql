SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

CREATE TABLE public.vaults (
    vault_id uuid NOT NULL,
    vault_hash text NOT NULL,
    state text NOT NULL,
    manifest_canonical bytea NOT NULL,
    decision text,
    decision_source text,
    decision_artifact_bytes bytea,
    decision_artifact_hash text,
    received_at timestamp with time zone NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    decided_at timestamp with time zone,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    CONSTRAINT vaults_decision_artifact_hash_check CHECK (((decision_artifact_hash IS NULL) OR ((char_length(decision_artifact_hash) = 71) AND ("left"(decision_artifact_hash, 7) = 'sha256:'::text)))),
    CONSTRAINT vaults_decision_check CHECK (((decision IS NULL) OR (decision = ANY (ARRAY['accepted'::text, 'rejected'::text])))),
    CONSTRAINT vaults_decision_source_check CHECK (((decision_source IS NULL) OR (decision_source = 'manager'::text))),
    CONSTRAINT vaults_expiry_check CHECK ((expires_at > received_at)),
    CONSTRAINT vaults_lifecycle_shape_check CHECK ((
CASE state
    WHEN 'invited'::text THEN ((decision IS NULL) AND (decision_source IS NULL) AND (decision_artifact_bytes IS NULL) AND (decision_artifact_hash IS NULL) AND (decided_at IS NULL))
    WHEN 'expired'::text THEN ((decision IS NULL) AND (decision_source IS NULL) AND (decision_artifact_bytes IS NULL) AND (decision_artifact_hash IS NULL) AND (decided_at IS NULL))
    WHEN 'accepted'::text THEN ((decision = 'accepted'::text) AND (decision_source = 'manager'::text) AND (octet_length(decision_artifact_bytes) > 0) AND (decision_artifact_hash IS NOT NULL) AND (decided_at IS NOT NULL))
    WHEN 'rejected'::text THEN ((decision = 'rejected'::text) AND (decision_source = 'manager'::text) AND (octet_length(decision_artifact_bytes) > 0) AND (decision_artifact_hash IS NOT NULL) AND (decided_at IS NOT NULL))
    ELSE false
END IS TRUE)),
    CONSTRAINT vaults_manifest_canonical_check CHECK ((octet_length(manifest_canonical) > 0)),
    CONSTRAINT vaults_state_check CHECK ((state = ANY (ARRAY['invited'::text, 'accepted'::text, 'rejected'::text, 'expired'::text]))),
    CONSTRAINT vaults_vault_hash_check CHECK (((char_length(vault_hash) = 71) AND ("left"(vault_hash, 7) = 'sha256:'::text)))
);

ALTER TABLE ONLY public.vaults
    ADD CONSTRAINT vaults_pkey PRIMARY KEY (vault_id);

ALTER TABLE ONLY public.vaults
    ADD CONSTRAINT vaults_vault_hash_key UNIQUE (vault_hash);

CREATE INDEX vaults_page_idx ON public.vaults USING btree (received_at DESC, vault_id DESC);

COMMENT ON INDEX public.vaults_page_idx IS 'Serves deterministic manager vault pages ordered by received time and identifier.';

GRANT SELECT ON TABLE public.vaults TO vks_signer_api;
GRANT SELECT ON TABLE public.vaults TO vks_signer_signer;

GRANT INSERT(vault_id) ON TABLE public.vaults TO vks_signer_signer;

GRANT INSERT(vault_hash) ON TABLE public.vaults TO vks_signer_signer;

GRANT UPDATE(state) ON TABLE public.vaults TO vks_signer_api;
GRANT INSERT(state) ON TABLE public.vaults TO vks_signer_signer;

GRANT INSERT(manifest_canonical) ON TABLE public.vaults TO vks_signer_signer;

GRANT UPDATE(decision) ON TABLE public.vaults TO vks_signer_api;

GRANT UPDATE(decision_source) ON TABLE public.vaults TO vks_signer_api;

GRANT UPDATE(decision_artifact_bytes) ON TABLE public.vaults TO vks_signer_api;

GRANT UPDATE(decision_artifact_hash) ON TABLE public.vaults TO vks_signer_api;

GRANT INSERT(received_at) ON TABLE public.vaults TO vks_signer_signer;

GRANT INSERT(expires_at) ON TABLE public.vaults TO vks_signer_signer;

GRANT UPDATE(decided_at) ON TABLE public.vaults TO vks_signer_api;

GRANT INSERT(created_at) ON TABLE public.vaults TO vks_signer_signer;

GRANT UPDATE(updated_at) ON TABLE public.vaults TO vks_signer_api;
GRANT INSERT(updated_at) ON TABLE public.vaults TO vks_signer_signer;
