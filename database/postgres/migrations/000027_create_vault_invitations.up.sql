SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- One invitation per later version: what this node's managers and the node
-- itself decided on that version. The decision columns are split by who may
-- write them, and the grants below enforce the split:
--
--   manager_*      the managers' acceptance or rejection, written by the API;
--   revocation_*   the managers' revocation of their acceptance, written by
--                  the API; only an accepted invitation can be revoked;
--   node_rejection_* the node's own signed rejection, written by the signer
--                  process at the deadline or after a client stop;
--   expired_at     the deadline passed with no decision;
--   expiry_notice_* the notice that the version expired, as it was received.
--
-- A manager decision and the node's own rejection exclude each other. state is
-- derived from these columns and cannot be written by anyone.
CREATE TABLE public.vault_invitations (
    invitation_id uuid NOT NULL,
    vault_hash text NOT NULL,
    vault_id uuid NOT NULL,
    manager_decision text,
    manager_artifact_bytes bytea,
    manager_artifact_hash text,
    manager_decided_at timestamp with time zone,
    node_rejection_bytes bytea,
    node_rejection_hash text,
    node_rejected_at timestamp with time zone,
    revocation_artifact_bytes bytea,
    revocation_artifact_hash text,
    revoked_at timestamp with time zone,
    expired_at timestamp with time zone,
    expiry_notice_canonical bytea,
    expiry_notice_at timestamp with time zone,
    expires_at timestamp with time zone NOT NULL,
    received_at timestamp with time zone NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    state text GENERATED ALWAYS AS (
        CASE
            WHEN manager_decision = 'accepted' THEN 'accepted'
            WHEN manager_decision = 'rejected' OR node_rejected_at IS NOT NULL THEN 'rejected'
            WHEN expired_at IS NOT NULL THEN 'expired'
            ELSE 'pending'
        END) STORED,
    CONSTRAINT vault_invitations_vault_hash_check CHECK (((char_length(vault_hash) = 71) AND ("left"(vault_hash, 7) = 'sha256:'::text))),
    CONSTRAINT vault_invitations_manager_artifact_hash_check CHECK (((manager_artifact_hash IS NULL) OR ((char_length(manager_artifact_hash) = 71) AND ("left"(manager_artifact_hash, 7) = 'sha256:'::text)))),
    CONSTRAINT vault_invitations_node_rejection_hash_check CHECK (((node_rejection_hash IS NULL) OR ((char_length(node_rejection_hash) = 71) AND ("left"(node_rejection_hash, 7) = 'sha256:'::text)))),
    CONSTRAINT vault_invitations_revocation_artifact_hash_check CHECK (((revocation_artifact_hash IS NULL) OR ((char_length(revocation_artifact_hash) = 71) AND ("left"(revocation_artifact_hash, 7) = 'sha256:'::text)))),
    CONSTRAINT vault_invitations_manager_decision_check CHECK (((manager_decision IS NULL) OR (manager_decision = ANY (ARRAY['accepted'::text, 'rejected'::text])))),
    CONSTRAINT vault_invitations_manager_shape_check CHECK ((((manager_decision IS NULL) = (manager_artifact_bytes IS NULL)) AND ((manager_decision IS NULL) = (manager_artifact_hash IS NULL)) AND ((manager_decision IS NULL) = (manager_decided_at IS NULL)) AND ((manager_artifact_bytes IS NULL) OR (octet_length(manager_artifact_bytes) > 0)))),
    CONSTRAINT vault_invitations_node_shape_check CHECK ((((node_rejected_at IS NULL) = (node_rejection_bytes IS NULL)) AND ((node_rejected_at IS NULL) = (node_rejection_hash IS NULL)) AND ((node_rejection_bytes IS NULL) OR (octet_length(node_rejection_bytes) > 0)))),
    CONSTRAINT vault_invitations_one_decision_check CHECK (((manager_decision IS NULL) OR (node_rejected_at IS NULL))),
    CONSTRAINT vault_invitations_revocation_shape_check CHECK ((((revoked_at IS NULL) = (revocation_artifact_bytes IS NULL)) AND ((revoked_at IS NULL) = (revocation_artifact_hash IS NULL)) AND ((revoked_at IS NULL) OR ((manager_decision IS NOT NULL) AND (manager_decision = 'accepted'::text))))),
    CONSTRAINT vault_invitations_expired_shape_check CHECK (((expired_at IS NULL) OR ((manager_decision IS NULL) AND (node_rejected_at IS NULL)))),
    CONSTRAINT vault_invitations_expiry_notice_shape_check CHECK (((expiry_notice_canonical IS NULL) = (expiry_notice_at IS NULL)))
);

ALTER TABLE ONLY public.vault_invitations
    ADD CONSTRAINT vault_invitations_pkey PRIMARY KEY (invitation_id);

ALTER TABLE ONLY public.vault_invitations
    ADD CONSTRAINT vault_invitations_vault_hash_key UNIQUE (vault_hash);

ALTER TABLE ONLY public.vault_invitations
    ADD CONSTRAINT vault_invitations_version_fkey FOREIGN KEY (vault_id, vault_hash) REFERENCES public.vault_versions(vault_id, vault_hash) ON DELETE RESTRICT;

ALTER TABLE ONLY public.vault_invitations
    ADD CONSTRAINT vault_invitations_vault_fkey FOREIGN KEY (vault_id) REFERENCES public.vaults(vault_id) ON DELETE RESTRICT;

CREATE INDEX vault_invitations_page_idx ON public.vault_invitations USING btree (received_at DESC, invitation_id DESC);

COMMENT ON INDEX public.vault_invitations_page_idx IS 'Serves deterministic manager invitation pages ordered by received time and identifier.';

CREATE INDEX vault_invitations_vault_idx ON public.vault_invitations USING btree (vault_id);

COMMENT ON INDEX public.vault_invitations_vault_idx IS 'Serves the invitations of one vault, read with its memory and by the vault guard.';

CREATE INDEX vault_invitations_due_idx ON public.vault_invitations USING btree (expires_at, invitation_id) WHERE (state = 'pending'::text);

COMMENT ON INDEX public.vault_invitations_due_idx IS 'Serves the deadline sweep: invitations still pending, by deadline.';

-- An invitation with a manager decision or a revocation is never deleted,
-- whoever asks: it is the managers' record. An invitation the node rejected
-- on its own may be deleted to make room for a later rejection. When that is
-- allowed (its deadline and its rejection both far enough in the past) is
-- decided by the statement that deletes it, with the caller's clock, not by
-- this trigger.
--
-- Each decision is written once: once the managers decided, their decision
-- columns keep their values; once they revoked, the revocation columns do;
-- once the node rejected, its rejection columns do. A statement that writes
-- the same values again passes.
CREATE FUNCTION public.vault_invitations_guard() RETURNS trigger LANGUAGE plpgsql AS $function$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF OLD.manager_decision IS NOT NULL OR OLD.revoked_at IS NOT NULL THEN
            RAISE EXCEPTION 'an invitation with a manager decision cannot be deleted' USING ERRCODE = 'check_violation';
        END IF;
        RETURN OLD;
    END IF;
    IF OLD.manager_decision IS NOT NULL
       AND (NEW.manager_decision, NEW.manager_artifact_bytes, NEW.manager_artifact_hash, NEW.manager_decided_at)
           IS DISTINCT FROM (OLD.manager_decision, OLD.manager_artifact_bytes, OLD.manager_artifact_hash, OLD.manager_decided_at) THEN
        RAISE EXCEPTION 'a manager decision on an invitation does not change' USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.revoked_at IS NOT NULL
       AND (NEW.revocation_artifact_bytes, NEW.revocation_artifact_hash, NEW.revoked_at)
           IS DISTINCT FROM (OLD.revocation_artifact_bytes, OLD.revocation_artifact_hash, OLD.revoked_at) THEN
        RAISE EXCEPTION 'a revocation of an invitation does not change' USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.node_rejected_at IS NOT NULL
       AND (NEW.node_rejection_bytes, NEW.node_rejection_hash, NEW.node_rejected_at)
           IS DISTINCT FROM (OLD.node_rejection_bytes, OLD.node_rejection_hash, OLD.node_rejected_at) THEN
        RAISE EXCEPTION 'the node''s rejection of an invitation does not change' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$function$;

CREATE TRIGGER vault_invitations_guard BEFORE UPDATE OR DELETE ON public.vault_invitations FOR EACH ROW EXECUTE FUNCTION public.vault_invitations_guard();

-- vaults_guard (see the vaults migration that defines it) reads this table,
-- so it is attached once the table exists.
CREATE TRIGGER vaults_guard BEFORE UPDATE OR DELETE ON public.vaults FOR EACH ROW EXECUTE FUNCTION public.vaults_guard();

-- With the guard in place, the signer process may record how far the chain
-- reaches, the node's seat and the restore mark, replace the first version
-- of an undecided joining row and delete such a row. vaults_guard refuses
-- every other use of these grants. The API role's grants on vaults are
-- unchanged.
GRANT UPDATE(final_sequence), UPDATE(membership), UPDATE(restored_from_backup) ON TABLE public.vaults TO vks_signer_signer;
GRANT UPDATE(vault_hash), UPDATE(manifest_canonical), UPDATE(received_at), UPDATE(expires_at) ON TABLE public.vaults TO vks_signer_signer;
GRANT DELETE ON TABLE public.vaults TO vks_signer_signer;

-- The signer process inserts an invitation without any manager column and
-- writes only the node's own rejection, the expiry and the expiry notice. The
-- API writes only the managers' decision and revocation. Neither can write
-- the other's columns, and neither can write state.
GRANT SELECT ON TABLE public.vault_invitations TO vks_signer_api, vks_signer_signer;
GRANT INSERT(invitation_id, vault_hash, vault_id, expires_at, received_at, created_at, updated_at) ON TABLE public.vault_invitations TO vks_signer_signer;
GRANT UPDATE(node_rejection_bytes), UPDATE(node_rejection_hash), UPDATE(node_rejected_at), UPDATE(expired_at), UPDATE(expiry_notice_canonical), UPDATE(expiry_notice_at), UPDATE(updated_at) ON TABLE public.vault_invitations TO vks_signer_signer;
GRANT DELETE ON TABLE public.vault_invitations TO vks_signer_signer;
GRANT UPDATE(manager_decision), UPDATE(manager_artifact_bytes), UPDATE(manager_artifact_hash), UPDATE(manager_decided_at), UPDATE(revocation_artifact_bytes), UPDATE(revocation_artifact_hash), UPDATE(revoked_at), UPDATE(updated_at) ON TABLE public.vault_invitations TO vks_signer_api;
