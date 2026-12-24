SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- The down refuses while either table holds a row: the copies this node
-- holds and the shares it pinned exist nowhere else on this node. On empty
-- tables it is the exact inverse of the up; the grants go with the tables.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.backup_copies)
       OR EXISTS (SELECT 1 FROM public.backup_pins) THEN
        RAISE EXCEPTION 'stored backup copies prevent downgrade';
    END IF;
END;
$$;

DROP TABLE public.backup_pins;
DROP TABLE public.backup_copies;
