SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- The node's own recovery keys, one row per vault and issue. A holder of a
-- vault encrypts a backup of its share to the recovery keys of the vault's
-- signers; the private key is sealed under the node's master key and never
-- leaves the signer process. announcement_* is the announcement of the key
-- as the node signed it with its identity key. A key is kept as it was
-- issued: no role rewrites or deletes one.
CREATE TABLE public.recovery_keys (
    vault_id uuid NOT NULL,
    issue bigint NOT NULL,
    public_key bytea NOT NULL,
    sealed_private_key bytea NOT NULL,
    announcement_canonical bytea NOT NULL,
    announcement_signature bytea NOT NULL,
    created_at timestamp with time zone NOT NULL,
    CONSTRAINT recovery_keys_issue_check CHECK ((issue >= 1)),
    CONSTRAINT recovery_keys_public_key_check CHECK (((octet_length(public_key) >= 1) AND (octet_length(public_key) <= 1024))),
    CONSTRAINT recovery_keys_announcement_canonical_check CHECK (((octet_length(announcement_canonical) >= 1) AND (octet_length(announcement_canonical) <= 2048))),
    CONSTRAINT recovery_keys_announcement_signature_check CHECK ((octet_length(announcement_signature) = 64))
);

ALTER TABLE ONLY public.recovery_keys
    ADD CONSTRAINT recovery_keys_pkey PRIMARY KEY (vault_id, issue);

ALTER TABLE ONLY public.recovery_keys
    ADD CONSTRAINT recovery_keys_public_key_key UNIQUE (vault_id, public_key);

ALTER TABLE ONLY public.recovery_keys
    ADD CONSTRAINT recovery_keys_vault_fkey FOREIGN KEY (vault_id) REFERENCES public.vaults(vault_id) ON DELETE RESTRICT;

-- The newest announcement this node verified from each other holder of a
-- vault: one row per vault and signer, replaced in place by a newer issue.
-- held_issues are the issues the holder still holds; raised_at is when the
-- node accepted the current issue, and conflict_recorded_at when it recorded
-- a second announcement of the same issue.
CREATE TABLE public.recovery_keys_seen (
    vault_id uuid NOT NULL,
    signer_id uuid NOT NULL,
    issue bigint NOT NULL,
    public_key bytea NOT NULL,
    held_issues bigint[] NOT NULL,
    announcement_canonical bytea NOT NULL,
    announcement_signature bytea NOT NULL,
    raised_at timestamp with time zone NOT NULL,
    conflict_recorded_at timestamp with time zone,
    updated_at timestamp with time zone NOT NULL,
    CONSTRAINT recovery_keys_seen_issue_check CHECK ((issue >= 1)),
    CONSTRAINT recovery_keys_seen_public_key_check CHECK (((octet_length(public_key) >= 1) AND (octet_length(public_key) <= 1024))),
    CONSTRAINT recovery_keys_seen_held_issues_check CHECK (((cardinality(held_issues) >= 1) AND (cardinality(held_issues) <= 64))),
    CONSTRAINT recovery_keys_seen_announcement_canonical_check CHECK (((octet_length(announcement_canonical) >= 1) AND (octet_length(announcement_canonical) <= 2048))),
    CONSTRAINT recovery_keys_seen_announcement_signature_check CHECK ((octet_length(announcement_signature) = 64))
);

ALTER TABLE ONLY public.recovery_keys_seen
    ADD CONSTRAINT recovery_keys_seen_pkey PRIMARY KEY (vault_id, signer_id);

ALTER TABLE ONLY public.recovery_keys_seen
    ADD CONSTRAINT recovery_keys_seen_vault_fkey FOREIGN KEY (vault_id) REFERENCES public.vaults(vault_id) ON DELETE RESTRICT;

-- The signer process issues and stores recovery keys and records the
-- announcements it verified. The API reads the public columns only: never a
-- sealed key and never an announcement's bytes.
GRANT SELECT, INSERT ON TABLE public.recovery_keys TO vks_signer_signer;
GRANT SELECT (vault_id, issue, public_key, created_at) ON TABLE public.recovery_keys TO vks_signer_api;
GRANT SELECT, INSERT ON TABLE public.recovery_keys_seen TO vks_signer_signer;
GRANT UPDATE (issue, public_key, held_issues, announcement_canonical, announcement_signature, raised_at, conflict_recorded_at, updated_at) ON TABLE public.recovery_keys_seen TO vks_signer_signer;
GRANT SELECT (vault_id, signer_id, issue, held_issues) ON TABLE public.recovery_keys_seen TO vks_signer_api;
