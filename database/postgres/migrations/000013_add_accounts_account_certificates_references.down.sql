SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

ALTER TABLE public.accounts DROP CONSTRAINT accounts_active_certificate_fkey;
