SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

CREATE INDEX account_epochs_account_fkey_idx ON public.account_epochs USING btree (account_id);

COMMENT ON INDEX public.account_epochs_account_fkey_idx IS 'Supports account-referenced epoch lookups and parent-row maintenance.';
