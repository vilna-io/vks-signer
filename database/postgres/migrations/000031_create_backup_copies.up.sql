SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- The verified copies this node holds: one signed encrypted backup of a
-- seat's share per account, round and seat, with the share's public part it
-- was verified against. A copy is deleted on its own; its round cannot be
-- deleted while it holds one.
CREATE TABLE public.backup_copies (
    account_id uuid NOT NULL,
    round_id uuid NOT NULL,
    seat text NOT NULL,
    signer_id uuid NOT NULL,
    backup_hash text NOT NULL,
    own_public_share bytea NOT NULL,
    canonical bytea NOT NULL,
    identity_signature bytea NOT NULL,
    stored_at timestamp with time zone NOT NULL,
    CONSTRAINT backup_copies_backup_hash_check CHECK (((char_length(backup_hash) = 71) AND ("left"(backup_hash, 7) = 'sha256:'::text))),
    CONSTRAINT backup_copies_own_public_share_check CHECK ((octet_length(own_public_share) = 33)),
    CONSTRAINT backup_copies_canonical_check CHECK (((octet_length(canonical) >= 1) AND (octet_length(canonical) <= 270336))),
    CONSTRAINT backup_copies_identity_signature_check CHECK ((octet_length(identity_signature) = 64))
);

ALTER TABLE ONLY public.backup_copies
    ADD CONSTRAINT backup_copies_pkey PRIMARY KEY (account_id, round_id, seat);

ALTER TABLE ONLY public.backup_copies
    ADD CONSTRAINT backup_copies_round_fkey FOREIGN KEY (account_id, round_id) REFERENCES public.backup_rounds(account_id, round_id) ON DELETE RESTRICT;

CREATE INDEX backup_copies_seat_idx ON public.backup_copies USING btree (account_id, seat, round_id);

COMMENT ON INDEX public.backup_copies_seat_idx IS 'Serves the copies of one account and seat in round order, for retention.';

-- The public part of each seat's share the node first verified for an
-- account. Every copy of that seat must carry the same one;
-- mismatch_recorded_at is when the node recorded a copy that did not.
CREATE TABLE public.backup_pins (
    account_id uuid NOT NULL,
    seat text NOT NULL,
    own_public_share bytea NOT NULL,
    pinned_at timestamp with time zone NOT NULL,
    mismatch_recorded_at timestamp with time zone,
    CONSTRAINT backup_pins_own_public_share_check CHECK ((octet_length(own_public_share) = 33))
);

ALTER TABLE ONLY public.backup_pins
    ADD CONSTRAINT backup_pins_pkey PRIMARY KEY (account_id, seat);

ALTER TABLE ONLY public.backup_pins
    ADD CONSTRAINT backup_pins_account_fkey FOREIGN KEY (account_id) REFERENCES public.backup_accounts(account_id) ON DELETE RESTRICT;

-- The signer process stores and deletes copies and records pins; a pin's
-- share never changes. The API reads which copies exist by hash, never a
-- copy's bytes, and nothing of the pins.
GRANT SELECT, INSERT, DELETE ON TABLE public.backup_copies TO vks_signer_signer;
GRANT SELECT, INSERT ON TABLE public.backup_pins TO vks_signer_signer;
GRANT UPDATE (mismatch_recorded_at) ON TABLE public.backup_pins TO vks_signer_signer;
GRANT SELECT (account_id, round_id, seat, signer_id, backup_hash) ON TABLE public.backup_copies TO vks_signer_api;
