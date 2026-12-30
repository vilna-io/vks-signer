SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

ALTER TABLE ONLY public.account_certificates
    ADD CONSTRAINT account_certificates_hash_key UNIQUE (certificate_hash);
