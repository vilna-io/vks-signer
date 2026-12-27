SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- The down refuses while a share an acceptance attests is stored: the
-- earlier schema ties every share to a try and would drop it with the try,
-- and the share exists nowhere else on the node. It refuses as well while a
-- try of role new holds a key attestation without a restore attestation:
-- the hub holds its bytes, and the earlier check cannot hold the row.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.restored_shares WHERE attempt_id IS NULL) THEN
        RAISE EXCEPTION 'restored shares attested by an acceptance prevent downgrade';
    END IF;
    IF EXISTS (
        SELECT 1
        FROM public.transfer_tries
        WHERE role = 'new'
          AND key_attestation_canonical IS NOT NULL
          AND attestation_canonical IS NULL) THEN
        RAISE EXCEPTION 'key attestations of a held share prevent downgrade';
    END IF;
END;
$$;

-- The earlier build signs no acceptance above key epoch zero and reads no
-- count of them.
DROP TABLE public.account_acceptance_counts;

DROP INDEX public.account_acceptances_successor_idx;

CREATE INDEX audit_events_once_payload_idx ON public.audit_events USING btree (event_type, event_payload_hash) WHERE (event_type = ANY (ARRAY['restore_part_issued'::text, 'share_restored'::text, 'account_refused_max_accounts'::text, 'transfer_key_attested'::text]));

COMMENT ON INDEX public.audit_events_once_payload_idx IS 'Serves the once-per-fact lookup of the restore_part_issued, share_restored, account_refused_max_accounts and transfer_key_attested events by type and payload hash.';

DROP INDEX public.audit_events_once_fact_idx;

ALTER TABLE public.transfer_tries DROP CONSTRAINT transfer_tries_key_attestation_shape_check,
    ADD CONSTRAINT transfer_tries_key_attestation_shape_check CHECK ((((key_attestation_canonical IS NULL) AND (key_attestation_signature IS NULL) AND (key_attested_at IS NULL)) OR ((key_attestation_canonical IS NOT NULL) AND (key_attestation_signature IS NOT NULL) AND (key_attested_at IS NOT NULL) AND ((role = 'kept'::text) OR (attestation_canonical IS NOT NULL)))));

REVOKE UPDATE (attempt_id) ON TABLE public.restored_shares FROM vks_signer_signer;

COMMENT ON COLUMN public.restored_shares.attempt_id IS NULL;

ALTER TABLE public.restored_shares ALTER COLUMN attempt_id SET NOT NULL;

-- Every count row is still unique on the earlier key: one per account.
REVOKE UPDATE (key_epoch) ON TABLE public.transfer_self_test_counts FROM vks_signer_signer;

COMMENT ON COLUMN public.transfer_self_test_counts.key_epoch IS NULL;

ALTER TABLE public.transfer_self_test_counts DROP CONSTRAINT transfer_self_test_counts_pkey;

ALTER TABLE public.transfer_self_test_counts ADD CONSTRAINT transfer_self_test_counts_pkey PRIMARY KEY (account_id, key_epoch);

-- The tries deleted by the up are not restored: a try can be dropped at any
-- time, and the hub opens it again.
DROP INDEX public.transfer_tries_one_per_account_key;
