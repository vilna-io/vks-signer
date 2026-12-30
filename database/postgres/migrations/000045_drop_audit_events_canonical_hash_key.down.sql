SET LOCAL lock_timeout = '5s';
-- The rebuild of the constraint's index reads the whole audit chain, so its
-- time grows with the chain and no fixed bound fits every node. A down runs
-- with the node stopped, so this file sets no statement bound, and the 0
-- also clears one set on the migration login, which would otherwise fail
-- the down each time it is run again. The lock bound stays.
SET LOCAL statement_timeout = 0;

ALTER TABLE ONLY public.audit_events
    ADD CONSTRAINT audit_events_canonical_hash_key UNIQUE (canonical_hash);
