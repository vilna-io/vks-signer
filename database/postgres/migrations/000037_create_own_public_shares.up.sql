SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- The node's own public share of an account at a key epoch, as it read it
-- from its own key attestation in the certificate or from its share: one per
-- account and key epoch, the first value read kept. Every later try of the
-- account and epoch reads it here, so a hub that aborts and reopens tries
-- cannot make the node open the share again. Rows are bounded by the key
-- material the node holds.
CREATE TABLE public.own_public_shares (
    account_id uuid NOT NULL,
    key_epoch bigint NOT NULL,
    own_public_share bytea NOT NULL,
    read_at timestamp with time zone NOT NULL,
    CONSTRAINT own_public_shares_key_epoch_check CHECK ((key_epoch >= 0)),
    CONSTRAINT own_public_shares_own_public_share_check CHECK ((octet_length(own_public_share) = 33))
);

ALTER TABLE ONLY public.own_public_shares
    ADD CONSTRAINT own_public_shares_pkey PRIMARY KEY (account_id, key_epoch);

ALTER TABLE ONLY public.own_public_shares
    ADD CONSTRAINT own_public_shares_material_fkey FOREIGN KEY (account_id, key_epoch) REFERENCES public.key_material(account_id, key_epoch) ON DELETE RESTRICT;

-- The signer process stores and reads the cache; a row is never rewritten
-- or deleted. The API has no grant.
GRANT SELECT, INSERT ON TABLE public.own_public_shares TO vks_signer_signer;
