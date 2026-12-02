SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

ALTER TABLE ONLY public.accounts
    ADD CONSTRAINT accounts_active_certificate_fkey FOREIGN KEY (account_id, key_epoch, active_certificate_hash) REFERENCES public.account_certificates(account_id, key_epoch, certificate_hash) ON DELETE RESTRICT;
