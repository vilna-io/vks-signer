SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- The final certificates of accounts the node holds no state of, kept as the
-- base a later transfer of the account to this node starts from: one row per
-- account and key epoch, the first certificate stored for an epoch kept. A
-- row is stored only for a certificate the node verified against its own
-- chain of the vault while it held a seat in its current final version.
-- certificate_file is the certificate with every participant's acceptance.
-- There is no reference to accounts: the node holds no account row of these
-- accounts.
CREATE TABLE public.account_history (
    account_id uuid NOT NULL,
    key_epoch bigint NOT NULL,
    vault_id uuid NOT NULL,
    vault_hash text NOT NULL,
    certificate_hash text NOT NULL,
    certificate_file bytea NOT NULL,
    stored_at timestamp with time zone NOT NULL,
    CONSTRAINT account_history_key_epoch_check CHECK ((key_epoch >= 0)),
    CONSTRAINT account_history_vault_hash_check CHECK (((char_length(vault_hash) = 71) AND ("left"(vault_hash, 7) = 'sha256:'::text))),
    CONSTRAINT account_history_certificate_hash_check CHECK (((char_length(certificate_hash) = 71) AND ("left"(certificate_hash, 7) = 'sha256:'::text))),
    CONSTRAINT account_history_certificate_file_check CHECK ((octet_length(certificate_file) >= 1))
);

ALTER TABLE ONLY public.account_history
    ADD CONSTRAINT account_history_pkey PRIMARY KEY (account_id, key_epoch);

ALTER TABLE ONLY public.account_history
    ADD CONSTRAINT account_history_certificate_hash_key UNIQUE (certificate_hash);

ALTER TABLE ONLY public.account_history
    ADD CONSTRAINT account_history_vault_fkey FOREIGN KEY (vault_id) REFERENCES public.vaults(vault_id) ON DELETE RESTRICT;

-- The signer process stores and reads the history; a row is never rewritten
-- or deleted. The API role has no grant on the table; the management API
-- shows a transfer only through the audit events it lists.
GRANT SELECT, INSERT ON TABLE public.account_history TO vks_signer_signer;
