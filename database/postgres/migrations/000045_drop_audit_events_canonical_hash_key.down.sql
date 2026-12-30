SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- The constraint builds its index over the whole chain within the statement
-- timeout above.
ALTER TABLE ONLY public.audit_events
    ADD CONSTRAINT audit_events_canonical_hash_key UNIQUE (canonical_hash);
