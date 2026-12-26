SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- The down refuses while an acceptance is kept nowhere else: a hub holds the
-- stored bytes, and a signature made again would differ from them.
DO $$
BEGIN
    IF EXISTS (
        SELECT 1
        FROM public.account_acceptances AS r
        WHERE NOT EXISTS (
            SELECT 1
            FROM public.account_certificates AS c
            WHERE c.account_id = r.account_id
              AND c.key_epoch = r.key_epoch
              AND c.certificate_hash = r.certificate_hash)) THEN
        RAISE EXCEPTION 'account acceptances not kept elsewhere prevent downgrade';
    END IF;
END;
$$;

-- Every row that passes the check is a copy of a certificate row. The grants
-- go with the table.
DROP TABLE public.account_acceptances;
