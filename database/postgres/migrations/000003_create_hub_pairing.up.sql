SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

CREATE TABLE public.hub_pairing (
    singleton boolean NOT NULL,
    hub_id uuid NOT NULL,
    identity_public_key bytea NOT NULL,
    identity_fingerprint text NOT NULL,
    endpoint text NOT NULL,
    session_generation bigint NOT NULL,
    paired_at timestamp with time zone NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    CONSTRAINT hub_pairing_endpoint_check CHECK ((char_length(endpoint) > 0)),
    CONSTRAINT hub_pairing_identity_fingerprint_check CHECK (((char_length(identity_fingerprint) = 71) AND ("left"(identity_fingerprint, 7) = 'sha256:'::text))),
    CONSTRAINT hub_pairing_identity_public_key_check CHECK ((octet_length(identity_public_key) > 0)),
    CONSTRAINT hub_pairing_session_generation_check CHECK ((session_generation >= 0)),
    CONSTRAINT hub_pairing_singleton_check CHECK (singleton)
);

ALTER TABLE ONLY public.hub_pairing
    ADD CONSTRAINT hub_pairing_pkey PRIMARY KEY (hub_id);

ALTER TABLE ONLY public.hub_pairing
    ADD CONSTRAINT hub_pairing_singleton_key UNIQUE (singleton);

GRANT SELECT,INSERT ON TABLE public.hub_pairing TO vks_signer_api;
GRANT SELECT ON TABLE public.hub_pairing TO vks_signer_signer;

GRANT UPDATE(session_generation) ON TABLE public.hub_pairing TO vks_signer_signer;

GRANT UPDATE(updated_at) ON TABLE public.hub_pairing TO vks_signer_api;
GRANT UPDATE(updated_at) ON TABLE public.hub_pairing TO vks_signer_signer;
