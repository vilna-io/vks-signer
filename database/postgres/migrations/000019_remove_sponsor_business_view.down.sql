-- Irreversible data loss: sponsor business projections that cannot be reconstructed (it refuses while any exist). Recover by rolling forward with a new migration.
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';
LOCK TABLE public.transactions IN SHARE ROW EXCLUSIVE MODE;

DO $$
BEGIN
    -- An empty/non-sponsor database has nothing to reconstruct. Never invent
    -- an old business view or remove history to make a downgrade succeed.
    IF EXISTS (SELECT 1 FROM public.transactions
        WHERE kind = 'sponsor_envelope' OR view->>'kind' = 'sponsor_envelope'
           OR view->'body'->'action'->>'kind' = 'sponsor_envelope'
           OR view->'body'->'action'->'event' ? 'inner') THEN
        RAISE EXCEPTION 'sponsor business projections cannot be reconstructed safely; migration 000019 reversal refused';
    END IF;
END;
$$;
