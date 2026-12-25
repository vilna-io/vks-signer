SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- The down refuses while a share is stored: a restored share exists nowhere
-- else on this node. On an empty table it is the exact inverse of the up;
-- the grants go with the table.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.restored_shares) THEN
        RAISE EXCEPTION 'restored shares prevent downgrade';
    END IF;
END;
$$;

DROP TABLE public.restored_shares;
