SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- The Hub this signer is paired with, one row: its identity key, endpoint and
-- the generation of the session the worker holds with it.
CREATE TABLE public.hub_pairing (
    singleton boolean NOT NULL,
    hub_id uuid NOT NULL,
    identity_public_key bytea NOT NULL,
    identity_fingerprint text NOT NULL,
    endpoint text NOT NULL,
    session_generation bigint NOT NULL,
    paired_at timestamp with time zone NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    CONSTRAINT hub_pairing_endpoint_check CHECK ((char_length(endpoint) > 0)),
    CONSTRAINT hub_pairing_identity_fingerprint_check CHECK (((char_length(identity_fingerprint) = 71) AND ("left"(identity_fingerprint, 7) = 'sha256:'::text))),
    CONSTRAINT hub_pairing_identity_public_key_check CHECK ((octet_length(identity_public_key) > 0)),
    CONSTRAINT hub_pairing_session_generation_check CHECK ((session_generation >= 0)),
    CONSTRAINT hub_pairing_singleton_check CHECK (singleton)
);

ALTER TABLE ONLY public.hub_pairing
    ADD CONSTRAINT hub_pairing_pkey PRIMARY KEY (hub_id);

ALTER TABLE ONLY public.hub_pairing
    ADD CONSTRAINT hub_pairing_singleton_key UNIQUE (singleton);

-- The API pairs the signer; the signer process advances the session
-- generation. Neither role may delete the pairing.
GRANT SELECT,INSERT ON TABLE public.hub_pairing TO vks_signer_api;
GRANT SELECT ON TABLE public.hub_pairing TO vks_signer_signer;
GRANT UPDATE(session_generation) ON TABLE public.hub_pairing TO vks_signer_signer;
GRANT UPDATE(updated_at) ON TABLE public.hub_pairing TO vks_signer_api;
GRANT UPDATE(updated_at) ON TABLE public.hub_pairing TO vks_signer_signer;

-- The worker holds the Hub session and the API is a separate process, so what
-- the worker learns about the paired Hub's support for this build is kept here
-- for the API to read. The row is keyed by the pairing it belongs to: the
-- primary key and the foreign key to the hub_pairing singleton allow at most
-- one row, and only for the Hub this signer is paired with.
--
-- ON DELETE CASCADE: neither runtime role may delete the pairing (no DELETE
-- grant), so the row lives as long as the pairing does. If the pairing is ever
-- removed by an operator, what that Hub said goes with it and is never shown
-- as the answer of the next Hub. The cascade runs with the table owner's
-- rights, so it needs no DELETE grant here.
--
-- Releases are MAJOR.MINOR.PATCH with each number at most 999999 and no
-- leading zero, the only form the protocol carries. Times are Unix
-- milliseconds, the unit the Hub signs them in; observed_at_unix_ms is the
-- worker's own clock in the same unit.
--
-- Every answer the signer accepted must fit, so the writer stores what these
-- CHECKs cannot hold in a form they can: a negative deadline as 0 (none), and
-- U+0000, which text cannot hold, in reason or detail as U+FFFD, cut back to
-- the byte limit at a character boundary.
CREATE TABLE public.hub_support (
    hub_id uuid NOT NULL,
    announced_release text NOT NULL,
    announced_capabilities text[] NOT NULL,
    hub_release text,
    state text NOT NULL,
    latest_release text,
    minimum_release text,
    supported_until_unix_ms bigint,
    update_required boolean,
    reason text NOT NULL,
    detail text NOT NULL,
    observed_at_unix_ms bigint NOT NULL,
    policy_bytes bytea,
    policy_signature bytea,
    policy_issued_at_unix_ms bigint,
    CONSTRAINT hub_support_announced_release_check CHECK ((announced_release ~ '^(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})$'::text)),
    CONSTRAINT hub_support_announced_capabilities_check CHECK ((cardinality(announced_capabilities) <= 64)),
    CONSTRAINT hub_support_hub_release_check CHECK ((hub_release ~ '^(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})$'::text)),
    CONSTRAINT hub_support_state_check CHECK ((state = ANY (ARRAY['supported'::text, 'update_available'::text, 'unknown'::text, 'update_required'::text]))),
    CONSTRAINT hub_support_latest_release_check CHECK ((latest_release ~ '^(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})$'::text)),
    CONSTRAINT hub_support_minimum_release_check CHECK (((minimum_release ~ '^(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})$'::text) AND (minimum_release <> '0.0.0'::text))),
    CONSTRAINT hub_support_supported_until_unix_ms_check CHECK ((supported_until_unix_ms >= 0)),
    CONSTRAINT hub_support_reason_check CHECK ((octet_length(reason) <= 64)),
    CONSTRAINT hub_support_detail_check CHECK ((octet_length(detail) <= 256)),
    CONSTRAINT hub_support_observed_at_unix_ms_check CHECK ((observed_at_unix_ms > 0)),
    CONSTRAINT hub_support_answer_shape_check CHECK ((((state = 'update_required'::text) AND (hub_release IS NULL) AND (latest_release IS NULL) AND (supported_until_unix_ms IS NULL) AND (update_required IS NULL) AND (minimum_release IS NOT NULL) AND (reason <> ''::text)) OR ((state <> 'update_required'::text) AND (hub_release IS NOT NULL) AND (latest_release IS NOT NULL) AND (supported_until_unix_ms IS NOT NULL) AND (update_required IS NOT NULL) AND (minimum_release IS NULL)))),
    CONSTRAINT hub_support_policy_bytes_check CHECK ((octet_length(policy_bytes) > 0)),
    CONSTRAINT hub_support_policy_signature_check CHECK ((octet_length(policy_signature) > 0)),
    CONSTRAINT hub_support_policy_issued_at_unix_ms_check CHECK ((policy_issued_at_unix_ms > 0)),
    CONSTRAINT hub_support_policy_shape_check CHECK ((((policy_bytes IS NULL) AND (policy_signature IS NULL) AND (policy_issued_at_unix_ms IS NULL)) OR ((policy_bytes IS NOT NULL) AND (policy_signature IS NOT NULL) AND (policy_issued_at_unix_ms IS NOT NULL))))
);

COMMENT ON TABLE public.hub_support IS 'Singleton worker-owned record of the paired Hub''s support for this build: the release and capabilities last announced; the last answer, either an admission (state supported, update_available, or unknown for a state this build does not name, with hub_release, latest_release, supported_until_unix_ms where 0 is no deadline, the update_required flag, reason and detail; minimum_release NULL) or a verified refusal (state update_required with minimum_release, reason and detail; the admission-only columns NULL); and the latest verified support policy as received (canonical bytes, Hub signature, issue time), replaced only by a strictly newer one and kept across answers. The state update_required means the Hub refused this release; the boolean column update_required belongs to an admission and means an update is mandatory while this release still connects, possibly until a scheduled deadline';

ALTER TABLE ONLY public.hub_support
    ADD CONSTRAINT hub_support_pkey PRIMARY KEY (hub_id);

ALTER TABLE ONLY public.hub_support
    ADD CONSTRAINT hub_support_hub_id_fkey FOREIGN KEY (hub_id) REFERENCES public.hub_pairing(hub_id) ON DELETE CASCADE;

-- The signer may update every column but the key: a row never moves to
-- another Hub, it is deleted with its pairing.
GRANT SELECT,INSERT ON TABLE public.hub_support TO vks_signer_signer;
GRANT SELECT ON TABLE public.hub_support TO vks_signer_api;
GRANT UPDATE(announced_release) ON TABLE public.hub_support TO vks_signer_signer;
GRANT UPDATE(announced_capabilities) ON TABLE public.hub_support TO vks_signer_signer;
GRANT UPDATE(hub_release) ON TABLE public.hub_support TO vks_signer_signer;
GRANT UPDATE(state) ON TABLE public.hub_support TO vks_signer_signer;
GRANT UPDATE(latest_release) ON TABLE public.hub_support TO vks_signer_signer;
GRANT UPDATE(minimum_release) ON TABLE public.hub_support TO vks_signer_signer;
GRANT UPDATE(supported_until_unix_ms) ON TABLE public.hub_support TO vks_signer_signer;
GRANT UPDATE(update_required) ON TABLE public.hub_support TO vks_signer_signer;
GRANT UPDATE(reason) ON TABLE public.hub_support TO vks_signer_signer;
GRANT UPDATE(detail) ON TABLE public.hub_support TO vks_signer_signer;
GRANT UPDATE(observed_at_unix_ms) ON TABLE public.hub_support TO vks_signer_signer;
GRANT UPDATE(policy_bytes) ON TABLE public.hub_support TO vks_signer_signer;
GRANT UPDATE(policy_signature) ON TABLE public.hub_support TO vks_signer_signer;
GRANT UPDATE(policy_issued_at_unix_ms) ON TABLE public.hub_support TO vks_signer_signer;
