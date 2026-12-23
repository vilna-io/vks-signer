SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- The down refuses while any later version is stored: those versions, final
-- ones among them, exist nowhere else on this node. On an empty table it is
-- the exact inverse of the up; the table's grants go with it.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.vault_versions) THEN
        RAISE EXCEPTION 'stored later vault versions prevent downgrade';
    END IF;
END;
$$;

DROP TABLE public.vault_versions;
DROP FUNCTION public.vault_versions_guard();
