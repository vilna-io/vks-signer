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

CREATE INDEX account_acceptances_successor_idx ON public.account_acceptances USING btree (account_id) WHERE (key_epoch >= 1);

COMMENT ON INDEX public.account_acceptances_successor_idx IS 'Serves the account count''s read of acceptances above key epoch zero, which keep an account without a row counted.';

-- The signer process stores, reads and raises the mark; it never moves a row
-- to another vault or deletes one. The API role has no grant on the table.
GRANT SELECT,INSERT ON TABLE public.account_acceptances TO vks_signer_signer;
GRANT UPDATE(key_epoch) ON TABLE public.account_acceptances TO vks_signer_signer;
GRANT UPDATE(certificate_hash) ON TABLE public.account_acceptances TO vks_signer_signer;
GRANT UPDATE(acceptance_bytes) ON TABLE public.account_acceptances TO vks_signer_signer;
GRANT UPDATE(acceptance_hash) ON TABLE public.account_acceptances TO vks_signer_signer;
GRANT UPDATE(accepted_at) ON TABLE public.account_acceptances TO vks_signer_signer;

-- The count of the node's acceptances of an account above key epoch zero,
-- one row per account, taken in the unit that stores a new acceptance: at
-- most 16 within a life of thirty days from the first acceptance it counts.
-- A count is never extended; past its end it counts as none, and the next
-- acceptance starts it again at one. Like the acceptance row, a count is
-- never deleted, so the table holds at most one row per account the node
-- accepted above key epoch zero. There is no reference to accounts: a node
-- accepts before it holds an account row.
CREATE TABLE public.account_acceptance_counts (
    account_id uuid NOT NULL,
    accepted integer NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    CONSTRAINT account_acceptance_counts_accepted_check CHECK (((accepted >= 1) AND (accepted <= 16)))
);

COMMENT ON TABLE public.account_acceptance_counts IS 'The count of the node''s acceptances of an account above key epoch zero within one life of thirty days: at most 16, never extended, counted as none past expires_at.';

ALTER TABLE ONLY public.account_acceptance_counts
    ADD CONSTRAINT account_acceptance_counts_pkey PRIMARY KEY (account_id);

-- The signer process takes and reads a count and starts it again past its
-- end; it never deletes one.
GRANT SELECT,INSERT ON TABLE public.account_acceptance_counts TO vks_signer_signer;
GRANT UPDATE(accepted) ON TABLE public.account_acceptance_counts TO vks_signer_signer;
GRANT UPDATE(expires_at) ON TABLE public.account_acceptance_counts TO vks_signer_signer;
GRANT UPDATE(updated_at) ON TABLE public.account_acceptance_counts TO vks_signer_signer;
