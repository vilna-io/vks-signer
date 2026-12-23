SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- What the node remembers about a vault beyond its versions.

-- Participants the node knows from the vault: those of every version on its
-- chain (origin chain) and of every version its managers accepted (origin
-- accepted_proposal, which also names the version it follows). A participant
-- named here is no longer a newcomer to the vault.
CREATE TABLE public.vault_known_participants (
    vault_id uuid NOT NULL,
    signer_id uuid NOT NULL,
    identity_fingerprint text NOT NULL,
    encryption_fingerprint text NOT NULL,
    seat text NOT NULL,
    origin text NOT NULL,
    source_vault_hash text NOT NULL,
    previous_vault_hash text,
    recorded_at timestamp with time zone NOT NULL,
    CONSTRAINT vault_known_participants_identity_fingerprint_check CHECK (((char_length(identity_fingerprint) = 71) AND ("left"(identity_fingerprint, 7) = 'sha256:'::text))),
    CONSTRAINT vault_known_participants_encryption_fingerprint_check CHECK (((char_length(encryption_fingerprint) = 71) AND ("left"(encryption_fingerprint, 7) = 'sha256:'::text))),
    CONSTRAINT vault_known_participants_source_vault_hash_check CHECK (((char_length(source_vault_hash) = 71) AND ("left"(source_vault_hash, 7) = 'sha256:'::text))),
    CONSTRAINT vault_known_participants_previous_vault_hash_check CHECK (((previous_vault_hash IS NULL) OR ((char_length(previous_vault_hash) = 71) AND ("left"(previous_vault_hash, 7) = 'sha256:'::text)))),
    CONSTRAINT vault_known_participants_origin_check CHECK ((origin = ANY (ARRAY['chain'::text, 'accepted_proposal'::text]))),
    CONSTRAINT vault_known_participants_previous_shape_check CHECK (((origin = 'chain'::text) OR (previous_vault_hash IS NOT NULL)))
);

ALTER TABLE ONLY public.vault_known_participants
    ADD CONSTRAINT vault_known_participants_pkey PRIMARY KEY (vault_id, signer_id, source_vault_hash);

ALTER TABLE ONLY public.vault_known_participants
    ADD CONSTRAINT vault_known_participants_vault_fkey FOREIGN KEY (vault_id) REFERENCES public.vaults(vault_id) ON DELETE RESTRICT;

CREATE INDEX vault_known_participants_identity_idx ON public.vault_known_participants USING btree (vault_id, identity_fingerprint);

COMMENT ON INDEX public.vault_known_participants_identity_idx IS 'Serves the lookup of a known participant by identity key fingerprint.';

CREATE INDEX vault_known_participants_encryption_idx ON public.vault_known_participants USING btree (vault_id, encryption_fingerprint);

COMMENT ON INDEX public.vault_known_participants_encryption_idx IS 'Serves the lookup of a known participant by encryption key fingerprint.';

-- Participants a version on the node's chain removed from the vault, with
-- the version that removed them. A removed participant is never let back in.
CREATE TABLE public.vault_removed_participants (
    vault_id uuid NOT NULL,
    signer_id uuid NOT NULL,
    identity_fingerprint text NOT NULL,
    encryption_fingerprint text NOT NULL,
    removed_by_vault_hash text NOT NULL,
    recorded_at timestamp with time zone NOT NULL,
    CONSTRAINT vault_removed_participants_identity_fingerprint_check CHECK (((char_length(identity_fingerprint) = 71) AND ("left"(identity_fingerprint, 7) = 'sha256:'::text))),
    CONSTRAINT vault_removed_participants_encryption_fingerprint_check CHECK (((char_length(encryption_fingerprint) = 71) AND ("left"(encryption_fingerprint, 7) = 'sha256:'::text))),
    CONSTRAINT vault_removed_participants_removed_by_vault_hash_check CHECK (((char_length(removed_by_vault_hash) = 71) AND ("left"(removed_by_vault_hash, 7) = 'sha256:'::text)))
);

ALTER TABLE ONLY public.vault_removed_participants
    ADD CONSTRAINT vault_removed_participants_pkey PRIMARY KEY (vault_id, signer_id);

ALTER TABLE ONLY public.vault_removed_participants
    ADD CONSTRAINT vault_removed_participants_vault_fkey FOREIGN KEY (vault_id) REFERENCES public.vaults(vault_id) ON DELETE RESTRICT;

-- Two versions of the same depth that both claim to be final: the node's own
-- final version and the conflicting one, each with the entry as it was
-- signed, kept for the report.
CREATE TABLE public.vault_conflicts (
    vault_id uuid NOT NULL,
    own_vault_hash text NOT NULL,
    conflicting_vault_hash text NOT NULL,
    own_entry_canonical bytea NOT NULL,
    conflicting_entry_canonical bytea NOT NULL,
    recorded_at timestamp with time zone NOT NULL,
    CONSTRAINT vault_conflicts_own_vault_hash_check CHECK (((char_length(own_vault_hash) = 71) AND ("left"(own_vault_hash, 7) = 'sha256:'::text))),
    CONSTRAINT vault_conflicts_conflicting_vault_hash_check CHECK (((char_length(conflicting_vault_hash) = 71) AND ("left"(conflicting_vault_hash, 7) = 'sha256:'::text))),
    CONSTRAINT vault_conflicts_distinct_check CHECK ((own_vault_hash <> conflicting_vault_hash))
);

ALTER TABLE ONLY public.vault_conflicts
    ADD CONSTRAINT vault_conflicts_pkey PRIMARY KEY (vault_id, own_vault_hash, conflicting_vault_hash);

ALTER TABLE ONLY public.vault_conflicts
    ADD CONSTRAINT vault_conflicts_vault_fkey FOREIGN KEY (vault_id) REFERENCES public.vaults(vault_id) ON DELETE RESTRICT;

-- The managers' confirmation that a version removing this node may follow
-- the previous version: at most one per previous version. The API records
-- it; the signer process deletes it once that version becomes final or is
-- withdrawn. The removing version stays stored while the record names it.
CREATE TABLE public.vault_removal_records (
    vault_id uuid NOT NULL,
    previous_vault_hash text NOT NULL,
    removing_vault_hash text NOT NULL,
    recorded_at timestamp with time zone NOT NULL,
    CONSTRAINT vault_removal_records_previous_vault_hash_check CHECK (((char_length(previous_vault_hash) = 71) AND ("left"(previous_vault_hash, 7) = 'sha256:'::text))),
    CONSTRAINT vault_removal_records_removing_vault_hash_check CHECK (((char_length(removing_vault_hash) = 71) AND ("left"(removing_vault_hash, 7) = 'sha256:'::text)))
);

ALTER TABLE ONLY public.vault_removal_records
    ADD CONSTRAINT vault_removal_records_pkey PRIMARY KEY (vault_id, previous_vault_hash);

ALTER TABLE ONLY public.vault_removal_records
    ADD CONSTRAINT vault_removal_records_version_fkey FOREIGN KEY (vault_id, removing_vault_hash) REFERENCES public.vault_versions(vault_id, vault_hash) ON DELETE RESTRICT;

ALTER TABLE ONLY public.vault_removal_records
    ADD CONSTRAINT vault_removal_records_vault_fkey FOREIGN KEY (vault_id) REFERENCES public.vaults(vault_id) ON DELETE RESTRICT;

-- The node's own acceptances of versions it knows only by hash, signed by its
-- identity key. sequence is filled once a manifest with that hash is seen.
CREATE TABLE public.vault_hash_only_acceptances (
    vault_id uuid NOT NULL,
    vault_hash text NOT NULL,
    sequence bigint,
    acceptance_bytes bytea NOT NULL,
    recorded_at timestamp with time zone NOT NULL,
    CONSTRAINT vault_hash_only_acceptances_vault_hash_check CHECK (((char_length(vault_hash) = 71) AND ("left"(vault_hash, 7) = 'sha256:'::text))),
    CONSTRAINT vault_hash_only_acceptances_sequence_check CHECK (((sequence IS NULL) OR ((sequence >= 1) AND (sequence <= 63)))),
    CONSTRAINT vault_hash_only_acceptances_bytes_check CHECK ((octet_length(acceptance_bytes) > 0))
);

ALTER TABLE ONLY public.vault_hash_only_acceptances
    ADD CONSTRAINT vault_hash_only_acceptances_pkey PRIMARY KEY (vault_id, vault_hash);

ALTER TABLE ONLY public.vault_hash_only_acceptances
    ADD CONSTRAINT vault_hash_only_acceptances_vault_fkey FOREIGN KEY (vault_id) REFERENCES public.vaults(vault_id) ON DELETE RESTRICT;

-- A verified lineage held until the version it leads to arrives: for a vault
-- the node has no row for yet, or a joining row without a live acceptance.
-- One per vault. It names no vault row on purpose: the row may not exist.
CREATE TABLE public.vault_pending_lineages (
    vault_id uuid NOT NULL,
    last_vault_hash text NOT NULL,
    lineage_canonical bytea NOT NULL,
    received_at timestamp with time zone NOT NULL,
    CONSTRAINT vault_pending_lineages_last_vault_hash_check CHECK (((char_length(last_vault_hash) = 71) AND ("left"(last_vault_hash, 7) = 'sha256:'::text))),
    CONSTRAINT vault_pending_lineages_bytes_check CHECK ((octet_length(lineage_canonical) > 0))
);

ALTER TABLE ONLY public.vault_pending_lineages
    ADD CONSTRAINT vault_pending_lineages_pkey PRIMARY KEY (vault_id);

CREATE INDEX vault_pending_lineages_received_idx ON public.vault_pending_lineages USING btree (received_at, vault_id);

COMMENT ON INDEX public.vault_pending_lineages_received_idx IS 'Serves the eviction of the oldest held lineage.';

-- The accounts of one vault that hold or are generating a key, by account:
-- the read that names the accounts a later version would leave unable to
-- sign. The predicate is the read's own. accounts holds one row per account
-- of this node, so the index is built inside the file's lock and statement
-- timeouts; a write to accounts waits for it at most that long.
CREATE INDEX accounts_vault_live_idx ON public.accounts USING btree (vault_id, account_id) WHERE (state = ANY (ARRAY['provisioning'::text, 'active'::text]));

COMMENT ON INDEX public.accounts_vault_live_idx IS 'Serves the provisioning and active accounts of one vault, by account.';

-- The API reads the vault memory, records the participants of a version its
-- managers accept and records a confirmed removal. The signer process records
-- the rest; it deletes only what it may evict or clear. Neither role may
-- update or delete a known or removed participant or a conflict.
GRANT SELECT ON TABLE public.vault_known_participants, public.vault_removed_participants, public.vault_conflicts, public.vault_removal_records, public.vault_hash_only_acceptances TO vks_signer_api;
GRANT INSERT ON TABLE public.vault_known_participants TO vks_signer_api;
GRANT INSERT ON TABLE public.vault_removal_records TO vks_signer_api;
GRANT SELECT, INSERT ON TABLE public.vault_known_participants, public.vault_removed_participants, public.vault_conflicts TO vks_signer_signer;
GRANT SELECT, DELETE ON TABLE public.vault_removal_records TO vks_signer_signer;
GRANT SELECT, INSERT, DELETE ON TABLE public.vault_hash_only_acceptances TO vks_signer_signer;
GRANT UPDATE(sequence) ON TABLE public.vault_hash_only_acceptances TO vks_signer_signer;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.vault_pending_lineages TO vks_signer_signer;
