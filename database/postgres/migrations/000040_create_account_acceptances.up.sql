SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- The node's acceptance of an account at its mark: the greatest key epoch it
-- signed a certificate of, the certificate it signed there and the signed
-- acceptance it answers for it. One row per account; the mark only rises and
-- the row is never deleted, so it outlives every try of the account. There
-- is no reference to accounts: a node signs before it holds an account row.
-- vault_id lets the writer take the vault lock without an account row.
-- acceptance_bytes holds what account_certificates.acceptance_bytes holds
-- for the same key epoch, bounded by account.MaxAcceptanceBytes.
CREATE TABLE public.account_acceptances (
    account_id uuid NOT NULL,
    vault_id uuid NOT NULL,
    key_epoch bigint NOT NULL,
    certificate_hash text NOT NULL,
    acceptance_bytes bytea NOT NULL,
    acceptance_hash text NOT NULL,
    accepted_at timestamp with time zone NOT NULL,
    CONSTRAINT account_acceptances_key_epoch_check CHECK ((key_epoch >= 0)),
    CONSTRAINT account_acceptances_certificate_hash_check CHECK (((char_length(certificate_hash) = 71) AND ("left"(certificate_hash, 7) = 'sha256:'::text))),
    CONSTRAINT account_acceptances_acceptance_bytes_check CHECK (((octet_length(acceptance_bytes) >= 1) AND (octet_length(acceptance_bytes) <= 2048))),
    CONSTRAINT account_acceptances_acceptance_hash_check CHECK (((char_length(acceptance_hash) = 71) AND ("left"(acceptance_hash, 7) = 'sha256:'::text)))
);

ALTER TABLE ONLY public.account_acceptances
    ADD CONSTRAINT account_acceptances_pkey PRIMARY KEY (account_id);

ALTER TABLE ONLY public.account_acceptances
    ADD CONSTRAINT account_acceptances_vault_fkey FOREIGN KEY (vault_id) REFERENCES public.vaults(vault_id) ON DELETE RESTRICT;

-- The signer process stores, reads and raises the mark; it never moves a row
-- to another vault or deletes one. The API role has no grant on the table.
GRANT SELECT, INSERT ON TABLE public.account_acceptances TO vks_signer_signer;
GRANT UPDATE (key_epoch, certificate_hash, acceptance_bytes, acceptance_hash, accepted_at) ON TABLE public.account_acceptances TO vks_signer_signer;

-- Every account that stored a certificate has accepted it: its row is the
-- certificate of its greatest key epoch, under the account's vault.
INSERT INTO public.account_acceptances
    (account_id, vault_id, key_epoch, certificate_hash, acceptance_bytes, acceptance_hash, accepted_at)
SELECT DISTINCT ON (c.account_id)
       c.account_id, a.vault_id, c.key_epoch, c.certificate_hash, c.acceptance_bytes,
       c.acceptance_hash, c.created_at
FROM public.account_certificates AS c
JOIN public.accounts AS a ON a.account_id = c.account_id
ORDER BY c.account_id, c.key_epoch DESC;
