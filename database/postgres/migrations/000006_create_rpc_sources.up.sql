SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- The RPC source the owner selected per chain, as ciphertext bound to the
-- signer, the chain and the source. Only the API reads or writes it.
CREATE TABLE public.rpc_sources (
    chain_gid text NOT NULL,
    source_id uuid NOT NULL,
    config_ciphertext bytea NOT NULL,
    CONSTRAINT rpc_sources_chain_gid_check CHECK ((chain_gid ~ '^[-a-z0-9]{3,8}:[-_a-zA-Z0-9]{1,32}$'::text)),
    CONSTRAINT rpc_sources_source_id_check CHECK ((source_id <> '00000000-0000-0000-0000-000000000000'::uuid)),
    CONSTRAINT rpc_sources_config_ciphertext_check CHECK ((octet_length(config_ciphertext) > 0))
);

COMMENT ON TABLE public.rpc_sources IS 'API-only owner-selected RPC configuration; versioned ciphertext bound to signer, chain and source UUID';

ALTER TABLE ONLY public.rpc_sources
    ADD CONSTRAINT rpc_sources_pkey PRIMARY KEY (chain_gid);

GRANT SELECT,INSERT,DELETE,UPDATE ON TABLE public.rpc_sources TO vks_signer_api;
