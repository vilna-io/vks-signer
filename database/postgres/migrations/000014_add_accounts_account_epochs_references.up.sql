SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

ALTER TABLE ONLY public.accounts
    ADD CONSTRAINT accounts_active_epoch_fkey FOREIGN KEY (account_id, key_epoch) REFERENCES public.account_epochs(account_id, key_epoch) ON DELETE RESTRICT DEFERRABLE INITIALLY DEFERRED;
