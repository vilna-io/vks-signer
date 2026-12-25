SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- The seat shares the node restored as a seat's new holder, sealed: one per
-- account, the share of the try with the attempt it was restored in, with
-- the suite and backend version it is sealed under and its own public share.
-- A share belongs to its try and goes with it, at an abort, at the end of
-- the manifest's window or when another try of the same key replaces it. A
-- later restore of the same account replaces the share, so a hub that opens
-- tries for many epochs of an account still leaves one row. A share is
-- stored only after the node verified its base certificate, the copy and the
-- parts and compared the restored share with the one the certificate records
-- for its seat, so rows are bounded by the real accounts the node holds a
-- try of. There is no reference to accounts, and the share is never in
-- key_material: a new holder has no account row of the account.
CREATE TABLE public.restored_shares (
    account_id uuid NOT NULL,
    key_epoch bigint NOT NULL,
    attempt_id uuid NOT NULL,
    seat text NOT NULL,
    suite text NOT NULL,
    backend_version text NOT NULL,
    sealed_bytes bytea NOT NULL,
    sealed_hash text NOT NULL,
    own_public_share bytea NOT NULL,
    stored_at timestamp with time zone NOT NULL,
    CONSTRAINT restored_shares_key_epoch_check CHECK ((key_epoch >= 1)),
    CONSTRAINT restored_shares_seat_check CHECK (((char_length(seat) >= 1) AND (char_length(seat) <= 256))),
    CONSTRAINT restored_shares_suite_check CHECK ((char_length(suite) > 0)),
    CONSTRAINT restored_shares_backend_version_check CHECK ((char_length(backend_version) > 0)),
    CONSTRAINT restored_shares_sealed_bytes_check CHECK ((octet_length(sealed_bytes) > 0)),
    CONSTRAINT restored_shares_sealed_hash_check CHECK (((char_length(sealed_hash) = 71) AND ("left"(sealed_hash, 7) = 'sha256:'::text))),
    CONSTRAINT restored_shares_own_public_share_check CHECK ((octet_length(own_public_share) = 33))
);

ALTER TABLE ONLY public.restored_shares
    ADD CONSTRAINT restored_shares_pkey PRIMARY KEY (account_id);

ALTER TABLE ONLY public.restored_shares
    ADD CONSTRAINT restored_shares_try_fkey FOREIGN KEY (account_id, key_epoch, attempt_id) REFERENCES public.transfer_tries(account_id, key_epoch, attempt_id) ON DELETE CASCADE;

-- The signer process stores a restored share, reads it, and deletes it when
-- a later restore of the account replaces it; it goes with its try by the
-- cascade. A share is never rewritten. The API has no grant.
GRANT SELECT, INSERT, DELETE ON TABLE public.restored_shares TO vks_signer_signer;
