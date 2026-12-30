SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- No statement reads a certificate row by its hash alone, and no foreign
-- key references the hash by itself: accounts_active_certificate_fkey
-- references account_certificates_identity_key. A certificate row is keyed
-- by its account and key epoch, so the insert that skips a conflict skips
-- only a second row for the same epoch, which its caller reads back and
-- compares.
ALTER TABLE public.account_certificates DROP CONSTRAINT account_certificates_hash_key;
