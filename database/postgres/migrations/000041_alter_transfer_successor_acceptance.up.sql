SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- One try per account. A hub may name any key epoch of an account, so the
-- epoch does not bound how many tries an account holds; an honest hub runs
-- one try of an account at a time. Every try of an account but the one of
-- its greatest key epoch is deleted with its answers, self-tests and
-- restored share (by their cascades): a hub opens a dropped try again.
DELETE FROM public.transfer_tries AS t
WHERE EXISTS (SELECT 1 FROM public.transfer_tries AS u
              WHERE u.account_id = t.account_id AND u.key_epoch > t.key_epoch);

CREATE UNIQUE INDEX transfer_tries_one_per_account_key ON public.transfer_tries USING btree (account_id);

COMMENT ON INDEX public.transfer_tries_one_per_account_key IS 'Enforces one transfer try per account: a try the node admits replaces the stored one, whatever its key epoch.';

-- One self-test count per account, so that a try at another key epoch does
-- not start a count again. The counts whose end has passed are deleted; the
-- rest of an account merge into one row that ends at the earliest end of
-- the merged ones, so no count outlives thirty days from its first take,
-- and holds at most the cap.
DELETE FROM public.transfer_self_test_counts WHERE expires_at <= now();

ALTER TABLE public.transfer_self_test_counts DROP CONSTRAINT transfer_self_test_counts_pkey;

WITH merged AS (DELETE FROM public.transfer_self_test_counts RETURNING *)
INSERT INTO public.transfer_self_test_counts (account_id, key_epoch, started, expires_at, updated_at)
SELECT account_id, max(key_epoch), least(320, sum(started))::integer, min(expires_at), max(updated_at)
FROM merged GROUP BY account_id;

ALTER TABLE public.transfer_self_test_counts ADD CONSTRAINT transfer_self_test_counts_pkey PRIMARY KEY (account_id);

COMMENT ON COLUMN public.transfer_self_test_counts.key_epoch IS 'The key epoch of the try that started the count.';

-- A take that starts the count again records the key epoch of its try.
GRANT UPDATE (key_epoch) ON TABLE public.transfer_self_test_counts TO vks_signer_signer;

-- A restored share an acceptance the node signed attests is detached from
-- its try: a null attempt disables restored_shares_try_fkey for the row
-- (MATCH SIMPLE), so the row survives its try's deletion, while a share
-- that names its try still goes with it.
ALTER TABLE public.restored_shares ALTER COLUMN attempt_id DROP NOT NULL;

COMMENT ON COLUMN public.restored_shares.attempt_id IS 'The try the share belongs to and goes with; null once an acceptance the node signed attests the share, after which no abort, replacement or sweep removes it.';

-- The signer process detaches a share; it never moves one to another try.
GRANT UPDATE (attempt_id) ON TABLE public.restored_shares TO vks_signer_signer;

-- A try of role new on a seat whose share an acceptance attests takes its
-- key attestation from that share, without a restore attestation of its
-- own: the check keeps only the three key attestation columns together.
ALTER TABLE public.transfer_tries DROP CONSTRAINT transfer_tries_key_attestation_shape_check,
    ADD CONSTRAINT transfer_tries_key_attestation_shape_check CHECK (
        (key_attestation_canonical IS NULL AND key_attestation_signature IS NULL AND key_attested_at IS NULL)
        OR (key_attestation_canonical IS NOT NULL AND key_attestation_signature IS NOT NULL AND key_attested_at IS NOT NULL));

-- The events the node appends once per fact are found by their type and
-- payload hash. The index is partial so that it holds only those events and
-- stays as small as they are on a long chain. It replaces the index over
-- four of the six types, whose predicate a lookup with all six in its type
-- list cannot use.
CREATE INDEX audit_events_once_fact_idx ON public.audit_events USING btree (event_type, event_payload_hash)
WHERE (event_type = ANY (ARRAY['restore_part_issued'::text, 'share_restored'::text,
    'account_refused_max_accounts'::text, 'transfer_key_attested'::text,
    'transfer_certificate_accepted'::text, 'account_switched'::text]));

COMMENT ON INDEX public.audit_events_once_fact_idx IS 'Serves the once-per-fact lookup of the restore_part_issued, share_restored, account_refused_max_accounts, transfer_key_attested, transfer_certificate_accepted and account_switched events by type and payload hash.';

DROP INDEX public.audit_events_once_payload_idx;

-- The account count reads the acceptances above key epoch zero, which keep
-- an account the node holds no row of counted; the index keeps that read
-- off the one acceptance row of every account the node holds.
CREATE INDEX account_acceptances_successor_idx ON public.account_acceptances USING btree (account_id) WHERE (key_epoch >= 1);

COMMENT ON INDEX public.account_acceptances_successor_idx IS 'Serves the account count''s read of acceptances above key epoch zero, which keep an account without a row counted.';

-- The count of the node's acceptances of an account above key epoch zero,
-- one row per account, taken in the unit that stores a new acceptance: at
-- most 16 within a life of thirty days from the first acceptance it counts.
-- A count is never extended; past its end it counts as none, and the next
-- acceptance starts it again at one. Like the acceptance row, a count is
-- never deleted, so the table holds at most one row per account the node
-- accepted above key epoch zero. There is no reference to accounts: a node
-- accepts before it holds an account row.
CREATE TABLE public.account_acceptance_counts (
    account_id uuid NOT NULL,
    accepted integer NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    CONSTRAINT account_acceptance_counts_accepted_check CHECK (((accepted >= 1) AND (accepted <= 16)))
);

ALTER TABLE ONLY public.account_acceptance_counts
    ADD CONSTRAINT account_acceptance_counts_pkey PRIMARY KEY (account_id);

COMMENT ON TABLE public.account_acceptance_counts IS 'The count of the node''s acceptances of an account above key epoch zero within one life of thirty days: at most 16, never extended, counted as none past expires_at.';

-- The signer process takes and reads a count and starts it again past its
-- end; it never deletes one. The API role has no grant on the table.
GRANT SELECT, INSERT ON TABLE public.account_acceptance_counts TO vks_signer_signer;
GRANT UPDATE (accepted, expires_at, updated_at) ON TABLE public.account_acceptance_counts TO vks_signer_signer;
