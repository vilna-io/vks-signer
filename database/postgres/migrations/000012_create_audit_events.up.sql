SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

CREATE TABLE public.audit_events (
    event_id uuid NOT NULL,
    signer_id uuid NOT NULL,
    vault_id uuid,
    account_id uuid,
    sequence bigint NOT NULL,
    previous_event_hash text,
    event_type text NOT NULL,
    event_payload_hash text NOT NULL,
    canonical_bytes bytea NOT NULL,
    canonical_hash text NOT NULL,
    identity_signature bytea NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    CONSTRAINT audit_events_canonical_bytes_check CHECK ((octet_length(canonical_bytes) > 0)),
    CONSTRAINT audit_events_canonical_hash_check CHECK (((char_length(canonical_hash) = 71) AND ("left"(canonical_hash, 7) = 'sha256:'::text))),
    CONSTRAINT audit_events_chain_origin_check CHECK ((((sequence = 0) AND (previous_event_hash IS NULL)) OR ((sequence > 0) AND (previous_event_hash IS NOT NULL)))),
    CONSTRAINT audit_events_event_payload_hash_check CHECK (((event_payload_hash = ''::text) OR (event_payload_hash ~ '^sha256:[0-9a-f]{64}$'::text))),
    CONSTRAINT audit_events_event_type_check CHECK ((char_length(event_type) > 0)),
    CONSTRAINT audit_events_identity_signature_check CHECK ((octet_length(identity_signature) > 0)),
    CONSTRAINT audit_events_previous_event_hash_check CHECK (((previous_event_hash IS NULL) OR ((char_length(previous_event_hash) = 71) AND ("left"(previous_event_hash, 7) = 'sha256:'::text)))),
    CONSTRAINT audit_events_sequence_check CHECK ((sequence >= 0))
);

ALTER TABLE ONLY public.audit_events
    ADD CONSTRAINT audit_events_canonical_hash_key UNIQUE (canonical_hash);

ALTER TABLE ONLY public.audit_events
    ADD CONSTRAINT audit_events_pkey PRIMARY KEY (event_id);

ALTER TABLE ONLY public.audit_events
    ADD CONSTRAINT audit_events_signer_sequence_key UNIQUE (signer_id, sequence);

CREATE INDEX audit_events_page_idx ON public.audit_events USING btree (created_at DESC, event_id DESC);

COMMENT ON INDEX public.audit_events_page_idx IS 'Serves deterministic manager audit-event pages ordered by creation time and identifier.';

ALTER TABLE ONLY public.audit_events
    ADD CONSTRAINT audit_events_account_id_fkey FOREIGN KEY (account_id) REFERENCES public.accounts(account_id) ON DELETE RESTRICT;

ALTER TABLE ONLY public.audit_events
    ADD CONSTRAINT audit_events_signer_id_fkey FOREIGN KEY (signer_id) REFERENCES public.signer_identity(signer_id) ON DELETE RESTRICT;

ALTER TABLE ONLY public.audit_events
    ADD CONSTRAINT audit_events_vault_id_fkey FOREIGN KEY (vault_id) REFERENCES public.vaults(vault_id) ON DELETE RESTRICT;

GRANT SELECT,INSERT ON TABLE public.audit_events TO vks_signer_api;
GRANT SELECT,INSERT ON TABLE public.audit_events TO vks_signer_signer;
