SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- account_id is the leading column of account_epochs_pkey, which serves
-- every read of an account's epochs and the checks of
-- account_epochs_account_fkey when an account row changes, so the index on
-- account_id alone duplicates it. The drop changes only the catalog; it runs
-- in a transaction, so that its down restores the index with its comment.
DROP INDEX public.account_epochs_account_fkey_idx;
