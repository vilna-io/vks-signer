SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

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
    ADD CONSTRAINT account_certificates_hash_key UNIQUE (certificate_hash);

ALTER TABLE ONLY public.account_certificates
    ADD CONSTRAINT account_certificates_identity_key UNIQUE (account_id, key_epoch, certificate_hash);

ALTER TABLE ONLY public.account_certificates
    ADD CONSTRAINT account_certificates_pkey PRIMARY KEY (account_id, key_epoch);

ALTER TABLE ONLY public.account_certificates
    ADD CONSTRAINT account_certificates_epoch_fkey FOREIGN KEY (account_id, key_epoch) REFERENCES public.account_epochs(account_id, key_epoch) ON DELETE RESTRICT;

GRANT SELECT ON TABLE public.account_certificates TO vks_signer_api;
GRANT SELECT,INSERT ON TABLE public.account_certificates TO vks_signer_signer;
