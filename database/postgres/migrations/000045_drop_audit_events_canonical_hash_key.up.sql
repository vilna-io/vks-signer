SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- No statement reads an event by its canonical hash. The canonical bytes
-- carry the event's identifier, its signer and its sequence, so two events
-- with one hash would already be two rows of one identifier, which the
-- primary key refuses, and one link of one signer's chain, which
-- audit_events_signer_sequence_key refuses. The index under the constraint
-- was the largest of the table and served nothing.
ALTER TABLE public.audit_events DROP CONSTRAINT audit_events_canonical_hash_key;
