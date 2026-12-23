SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- The down refuses while any invitation is stored: the managers' decisions
-- and the node's own rejections exist nowhere else on this node. On an empty
-- table it is the exact inverse of the up; the table's grants go with it.
--
-- The signer's grants the guard limits on vaults are revoked first, then
-- vaults_guard is detached, because it reads this table. No schema version
-- holds those grants without the guard.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.vault_invitations) THEN
        RAISE EXCEPTION 'stored vault invitations prevent downgrade';
    END IF;
END;
$$;

REVOKE DELETE ON TABLE public.vaults FROM vks_signer_signer;
REVOKE UPDATE(vault_hash), UPDATE(manifest_canonical), UPDATE(received_at), UPDATE(expires_at) ON TABLE public.vaults FROM vks_signer_signer;
REVOKE UPDATE(final_sequence), UPDATE(membership), UPDATE(restored_from_backup) ON TABLE public.vaults FROM vks_signer_signer;

DROP TRIGGER vaults_guard ON public.vaults;
DROP TABLE public.vault_invitations;
DROP FUNCTION public.vault_invitations_guard();
