SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- The down refuses while any of these tables holds a row: known and removed
-- participants, conflicts, removal records and the node's own acceptances
-- exist nowhere else on this node, and a held lineage is kept with them so
-- that the down never discards part of what the node knows about a vault. On
-- empty tables it is the exact inverse of the up; the grants go with them.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.vault_known_participants)
       OR EXISTS (SELECT 1 FROM public.vault_removed_participants)
       OR EXISTS (SELECT 1 FROM public.vault_conflicts)
       OR EXISTS (SELECT 1 FROM public.vault_removal_records)
       OR EXISTS (SELECT 1 FROM public.vault_hash_only_acceptances)
       OR EXISTS (SELECT 1 FROM public.vault_pending_lineages) THEN
        RAISE EXCEPTION 'stored vault memory prevents downgrade';
    END IF;
END;
$$;

DROP INDEX public.accounts_vault_live_idx;
DROP TABLE public.vault_pending_lineages;
DROP TABLE public.vault_hash_only_acceptances;
DROP TABLE public.vault_removal_records;
DROP TABLE public.vault_conflicts;
DROP TABLE public.vault_removed_participants;
DROP TABLE public.vault_known_participants;
