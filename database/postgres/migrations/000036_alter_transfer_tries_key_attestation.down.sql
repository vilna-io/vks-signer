SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- The down refuses while a try holds a key attestation: the hub holds the
-- stored bytes, and a signature made again would differ from them. Without
-- one the columns hold nothing, and dropping them takes their checks and
-- grants with them.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.transfer_tries WHERE key_attestation_canonical IS NOT NULL) THEN
        RAISE EXCEPTION 'key attestations of transfer tries prevent downgrade';
    END IF;
END;
$$;

ALTER TABLE public.transfer_tries
    DROP CONSTRAINT transfer_tries_key_attestation_shape_check,
    DROP CONSTRAINT transfer_tries_key_attestation_signature_check,
    DROP CONSTRAINT transfer_tries_key_attestation_canonical_check,
    DROP COLUMN key_attested_at,
    DROP COLUMN key_attestation_signature,
    DROP COLUMN key_attestation_canonical;
