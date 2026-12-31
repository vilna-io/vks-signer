SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

DROP TRIGGER vault_invitations_guard ON public.vault_invitations;
DROP FUNCTION public.vault_invitations_guard();
DROP TABLE public.vault_invitations;
DROP TRIGGER vault_versions_guard ON public.vault_versions;
DROP FUNCTION public.vault_versions_guard();
DROP TABLE public.vault_versions;
DROP TRIGGER vaults_guard ON public.vaults;
DROP FUNCTION public.vaults_guard();
DROP TABLE public.vaults;
