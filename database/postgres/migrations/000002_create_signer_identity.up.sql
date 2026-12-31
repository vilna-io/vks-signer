SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- The node's own identity, one row: its signer and party name, the public
-- identity and encryption keys with their fingerprints, and both private
-- keys sealed under the master key.
CREATE TABLE public.signer_identity (
    singleton boolean NOT NULL,
    signer_id uuid NOT NULL,
    party_name text NOT NULL,
    identity_public_key bytea NOT NULL,
    identity_fingerprint text NOT NULL,
    encryption_public_key bytea NOT NULL,
    encryption_fingerprint text NOT NULL,
    sealed_identity_key bytea NOT NULL,
    sealed_encryption_key bytea NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    CONSTRAINT signer_identity_encryption_fingerprint_check CHECK (((char_length(encryption_fingerprint) = 71) AND ("left"(encryption_fingerprint, 7) = 'sha256:'::text))),
    CONSTRAINT signer_identity_encryption_public_key_check CHECK ((octet_length(encryption_public_key) > 0)),
    CONSTRAINT signer_identity_fingerprint_check CHECK (((char_length(identity_fingerprint) = 71) AND ("left"(identity_fingerprint, 7) = 'sha256:'::text))),
    CONSTRAINT signer_identity_party_name_check CHECK ((party_name = ('urn:vks:signer:'::text || (signer_id)::text))),
    CONSTRAINT signer_identity_public_key_check CHECK ((octet_length(identity_public_key) > 0)),
    CONSTRAINT signer_identity_sealed_keys_check CHECK (((octet_length(sealed_identity_key) > 0) AND (octet_length(sealed_encryption_key) > 0))),
    CONSTRAINT signer_identity_singleton_check CHECK (singleton)
);

ALTER TABLE ONLY public.signer_identity
    ADD CONSTRAINT signer_identity_pkey PRIMARY KEY (signer_id);

ALTER TABLE ONLY public.signer_identity
    ADD CONSTRAINT signer_identity_singleton_key UNIQUE (singleton);

-- The signer process creates the identity once; neither role changes or
-- deletes it.
GRANT SELECT ON TABLE public.signer_identity TO vks_signer_api;
GRANT SELECT,INSERT ON TABLE public.signer_identity TO vks_signer_signer;
