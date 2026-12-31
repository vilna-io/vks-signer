SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

ALTER TABLE public.accounts DROP CONSTRAINT accounts_active_epoch_fkey;
ALTER TABLE public.accounts DROP CONSTRAINT accounts_active_certificate_fkey;
DROP TABLE public.account_certificates;
DROP TABLE public.key_material;
DROP TABLE public.account_epochs;
DROP TABLE public.accounts;
