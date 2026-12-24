SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- The down refuses while either table holds a row: the node's recovery keys
-- and the announcements it verified exist nowhere else on this node. On empty
-- tables it is the exact inverse of the up; the grants go with the tables.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.recovery_keys)
       OR EXISTS (SELECT 1 FROM public.recovery_keys_seen) THEN
        RAISE EXCEPTION 'stored recovery keys prevent downgrade';
    END IF;
END;
$$;

DROP TABLE public.recovery_keys_seen;
DROP TABLE public.recovery_keys;
