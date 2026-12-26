SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- lint:safe-down the index holds no data
CREATE INDEX audit_events_transfer_payload_idx ON public.audit_events USING btree (event_type, event_payload_hash) WHERE (event_type = ANY (ARRAY['restore_part_issued'::text, 'share_restored'::text, 'account_refused_max_accounts'::text]));

COMMENT ON INDEX public.audit_events_transfer_payload_idx IS 'Serves the once-per-fact lookup of the restore_part_issued, share_restored and account_refused_max_accounts events by type and payload hash.';

DROP INDEX public.audit_events_once_payload_idx;
