SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- The down refuses while any of these tables holds a row: the node's rounds,
-- their key sets and its attestations exist nowhere else on this node. On
-- empty tables it is the exact inverse of the up; the grants go with the
-- tables.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.backup_accounts)
       OR EXISTS (SELECT 1 FROM public.backup_rounds)
       OR EXISTS (SELECT 1 FROM public.backup_round_keys) THEN
        RAISE EXCEPTION 'stored backup rounds prevent downgrade';
    END IF;
END;
$$;

DROP TABLE public.backup_round_keys;
DROP TABLE public.backup_rounds;
DROP TABLE public.backup_accounts;
