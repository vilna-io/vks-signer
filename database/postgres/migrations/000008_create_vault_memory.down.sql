SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

DROP TABLE public.vault_pending_lineages;
DROP TABLE public.vault_removal_records;
DROP TABLE public.vault_conflicts;
DROP TABLE public.vault_removed_participants;
DROP TABLE public.vault_known_participants;
