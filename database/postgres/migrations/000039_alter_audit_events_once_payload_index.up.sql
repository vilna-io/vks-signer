SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- The events the node appends once per fact, whatever the hub redelivers,
-- are found by their type and payload hash. The index is partial so that it
-- covers only those events and its build stays short on a long chain. It
-- replaces the index over three of the four types, whose predicate a lookup
-- with all four in its type list cannot use.
CREATE INDEX audit_events_once_payload_idx ON public.audit_events USING btree (event_type, event_payload_hash) WHERE (event_type = ANY (ARRAY['restore_part_issued'::text, 'share_restored'::text, 'account_refused_max_accounts'::text, 'transfer_key_attested'::text]));

COMMENT ON INDEX public.audit_events_once_payload_idx IS 'Serves the once-per-fact lookup of the restore_part_issued, share_restored, account_refused_max_accounts and transfer_key_attested events by type and payload hash.';

DROP INDEX public.audit_events_transfer_payload_idx;
