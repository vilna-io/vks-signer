SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

COMMENT ON INDEX public.audit_events_account_sequence_idx IS 'Serves AuditEventFindLatestByAccountID, the newest event of an account by sequence. Events without an account are not held.';
