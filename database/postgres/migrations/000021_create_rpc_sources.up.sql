SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

CREATE TABLE public.rpc_sources (
    chain_gid text PRIMARY KEY CHECK (chain_gid ~ '^[-a-z0-9]{3,8}:[-_a-zA-Z0-9]{1,32}$'),
    source_id uuid NOT NULL CHECK (source_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    config_ciphertext bytea NOT NULL CHECK (octet_length(config_ciphertext) > 0)
);
COMMENT ON TABLE public.rpc_sources IS 'API-only owner-selected RPC configuration; versioned ciphertext bound to signer, chain and source UUID';
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.rpc_sources TO vks_signer_api;
