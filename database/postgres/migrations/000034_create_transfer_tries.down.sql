SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

DROP INDEX public.audit_events_transfer_payload_idx;

-- Plain drops: tries are disposable, a hub opens another; no share lives
-- here. The grants go with the tables.
DROP TABLE public.transfer_answers;
DROP TABLE public.transfer_tries;
