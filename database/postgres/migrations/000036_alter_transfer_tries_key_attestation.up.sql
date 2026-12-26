SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- The key attestation the node signed for a try: as a holder that keeps its
-- seat when it admits the try, or as the seat's new holder together with the
-- share it restored. It is stored once and answered byte for byte. A try of
-- role new takes one only beside its restore attestation, which the check of
-- the restore attestation keeps to role new; the two are separate artifacts.
ALTER TABLE public.transfer_tries
    ADD COLUMN key_attestation_canonical bytea,
    ADD COLUMN key_attestation_signature bytea,
    ADD COLUMN key_attested_at timestamp with time zone,
    ADD CONSTRAINT transfer_tries_key_attestation_canonical_check CHECK ((octet_length(key_attestation_canonical) <= 2048)),
    ADD CONSTRAINT transfer_tries_key_attestation_signature_check CHECK ((octet_length(key_attestation_signature) = 64)),
    ADD CONSTRAINT transfer_tries_key_attestation_shape_check CHECK ((((key_attestation_canonical IS NULL) AND (key_attestation_signature IS NULL) AND (key_attested_at IS NULL)) OR ((key_attestation_canonical IS NOT NULL) AND (key_attestation_signature IS NOT NULL) AND (key_attested_at IS NOT NULL) AND ((role = 'kept'::text) OR (attestation_canonical IS NOT NULL)))));

-- The signer process signs a try's key attestation once and clears it with
-- the restore attestation when a later restore replaces the share.
GRANT UPDATE (key_attestation_canonical, key_attestation_signature, key_attested_at) ON TABLE public.transfer_tries TO vks_signer_signer;
