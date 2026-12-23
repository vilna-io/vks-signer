SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- The down refuses while any invitation is stored: the managers' decisions
-- and the node's own rejections exist nowhere else on this node. On an empty
-- table it is the exact inverse of the up; the table's grants go with it.
--
-- vaults_guard is detached from vaults first, because it reads this table.
-- The down of the vaults migration that defines it revokes every grant the
-- guard limits. Until that down runs, the signer role could rewrite or delete
-- a vault unguarded, so apply these downs together, with the API and the
-- signer stopped.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.vault_invitations) THEN
        RAISE EXCEPTION 'stored vault invitations prevent downgrade';
    END IF;
END;
$$;

DROP TRIGGER vaults_guard ON public.vaults;
DROP TABLE public.vault_invitations;
DROP FUNCTION public.vault_invitations_guard();
