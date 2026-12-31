SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- A vault the node was invited to or joins, with its first version: its
-- manifest, hash, window and the managers' decision on it. Later versions live
-- in vault_versions. final_sequence says how far the node's chain of the vault
-- reaches (0 while the first version is the current final one) and membership
-- whether this node still holds a seat.
--
-- A node that joins a vault through a later version creates its row in state
-- joining: it holds the first version of the lineage that leads to the
-- proposal, and no decision of its own on that first version. The row becomes
-- joined when the proposal becomes final. Neither state carries a decision on
-- the first version, and neither is bound to the first version's window,
-- which this node was never invited to. A joined row has a later version as
-- its current final one (final_sequence of 1 or more). The signer's insert
-- names neither final_sequence nor any decision column, so these constraints
-- alone keep it from creating a decided or a joined row.
--
-- root_entry_canonical keeps the first version together with the acceptances
-- of every participant, as the canonical lineage entry a verified lineage
-- carries it in (vault_versions.entry_canonical does the same for later
-- versions). It stays empty until a verified lineage brings them. The node
-- writes it only from a lineage it verified whose first entry is the row's
-- first version; the database holds the bytes, not that check.
CREATE TABLE public.vaults (
    vault_id uuid NOT NULL,
    vault_hash text NOT NULL,
    state text NOT NULL,
    manifest_canonical bytea NOT NULL,
    decision text,
    decision_source text,
    decision_artifact_bytes bytea,
    decision_artifact_hash text,
    received_at timestamp with time zone NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    decided_at timestamp with time zone,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    -- lint:default-ok VaultInsert does not name it: a vault starts on its first version
    final_sequence bigint DEFAULT 0 NOT NULL,
    -- lint:default-ok VaultInsert does not name it: a vault starts with this node on a seat
    membership text DEFAULT 'member'::text NOT NULL,
    root_entry_canonical bytea,
    CONSTRAINT vaults_decision_artifact_hash_check CHECK (((decision_artifact_hash IS NULL) OR ((char_length(decision_artifact_hash) = 71) AND ("left"(decision_artifact_hash, 7) = 'sha256:'::text)))),
    CONSTRAINT vaults_decision_check CHECK (((decision IS NULL) OR (decision = ANY (ARRAY['accepted'::text, 'rejected'::text])))),
    CONSTRAINT vaults_decision_source_check CHECK (((decision_source IS NULL) OR (decision_source = 'manager'::text))),
    CONSTRAINT vaults_manifest_canonical_check CHECK ((octet_length(manifest_canonical) > 0)),
    CONSTRAINT vaults_vault_hash_check CHECK (((char_length(vault_hash) = 71) AND ("left"(vault_hash, 7) = 'sha256:'::text))),
    CONSTRAINT vaults_final_sequence_check CHECK (((final_sequence >= 0) AND (final_sequence <= 63))),
    CONSTRAINT vaults_membership_check CHECK ((membership = ANY (ARRAY['member'::text, 'replaced'::text]))),
    CONSTRAINT vaults_final_sequence_shape_check CHECK (((final_sequence = 0) OR (state = ANY (ARRAY['accepted'::text, 'joined'::text])))),
    CONSTRAINT vaults_joined_sequence_check CHECK (((state <> 'joined'::text) OR (final_sequence >= 1))),
    CONSTRAINT vaults_state_check CHECK ((state = ANY (ARRAY['invited'::text, 'accepted'::text, 'rejected'::text, 'expired'::text, 'joining'::text, 'joined'::text]))),
    CONSTRAINT vaults_lifecycle_shape_check CHECK ((
CASE state
    WHEN 'invited'::text THEN ((decision IS NULL) AND (decision_source IS NULL) AND (decision_artifact_bytes IS NULL) AND (decision_artifact_hash IS NULL) AND (decided_at IS NULL))
    WHEN 'expired'::text THEN ((decision IS NULL) AND (decision_source IS NULL) AND (decision_artifact_bytes IS NULL) AND (decision_artifact_hash IS NULL) AND (decided_at IS NULL))
    WHEN 'accepted'::text THEN ((decision = 'accepted'::text) AND (decision_source = 'manager'::text) AND (octet_length(decision_artifact_bytes) > 0) AND (decision_artifact_hash IS NOT NULL) AND (decided_at IS NOT NULL))
    WHEN 'rejected'::text THEN ((decision = 'rejected'::text) AND (decision_source = 'manager'::text) AND (octet_length(decision_artifact_bytes) > 0) AND (decision_artifact_hash IS NOT NULL) AND (decided_at IS NOT NULL))
    WHEN 'joining'::text THEN ((decision IS NULL) AND (decision_source IS NULL) AND (decision_artifact_bytes IS NULL) AND (decision_artifact_hash IS NULL) AND (decided_at IS NULL))
    WHEN 'joined'::text THEN ((decision IS NULL) AND (decision_source IS NULL) AND (decision_artifact_bytes IS NULL) AND (decision_artifact_hash IS NULL) AND (decided_at IS NULL))
    ELSE false
END IS TRUE)),
    CONSTRAINT vaults_expiry_check CHECK (((expires_at > received_at) OR (state = ANY (ARRAY['joining'::text, 'joined'::text])))),
    CONSTRAINT vaults_root_entry_canonical_check CHECK (((root_entry_canonical IS NULL) OR (octet_length(root_entry_canonical) > 0)))
);

ALTER TABLE ONLY public.vaults
    ADD CONSTRAINT vaults_pkey PRIMARY KEY (vault_id);

ALTER TABLE ONLY public.vaults
    ADD CONSTRAINT vaults_vault_hash_key UNIQUE (vault_hash);

CREATE INDEX vaults_expiry_sweep_idx ON public.vaults USING btree (expires_at, vault_id) WHERE (state = 'invited'::text);

COMMENT ON INDEX public.vaults_expiry_sweep_idx IS 'Serves the expiry sweep: invitations still awaiting a decision, by window.';

CREATE INDEX vaults_page_idx ON public.vaults USING btree (received_at DESC, vault_id DESC);

COMMENT ON INDEX public.vaults_page_idx IS 'Serves deterministic manager vault pages ordered by received time and identifier.';

-- vaults_guard keeps the first version of a vault as it was received, limits
-- what may be deleted, and makes a vault this node joins as a newcomer exist
-- only through a proposal its managers accepted. It runs on update and
-- delete; an insert is held by the column grants and the constraints above,
-- so a data-only restore by the table owner admits the rows as they were.
--
--   * a row becomes joining only when it is created, and leaves joining only
--     to become joined;
--   * a row becomes joined only from joining, and only while an invitation of
--     the vault carries the managers' acceptance and no revocation; a joined
--     row stays joined;
--   * a seat given up (membership replaced) is not taken back;
--   * the chain only grows: final_sequence never goes back;
--   * only a joining row whose managers have decided nothing may be deleted:
--     a joining node may give up a proposal it only stored;
--   * the first version (hash, manifest, received and expiry times) never
--     changes, except on a joining row whose managers have decided nothing,
--     where a later lineage may replace the first version it was built on;
--   * the root entry is written once: it goes from empty to a value and keeps
--     that value, except on a row whose first version changes in the same
--     statement, which follows the first version it belongs to.
--
-- A PL/pgSQL body resolves the tables it names when it runs, not when it is
-- created, so the guard reads vault_invitations, created below. Its reads take
-- no lock: the services lock the vault row before they write the vault or its
-- invitations, which orders them.
CREATE FUNCTION public.vaults_guard() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF OLD.state <> 'joining' OR EXISTS (
            SELECT 1 FROM public.vault_invitations i
            WHERE i.vault_id = OLD.vault_id AND i.manager_decision IS NOT NULL) THEN
            RAISE EXCEPTION 'only an undecided joining vault may be deleted' USING ERRCODE = 'check_violation';
        END IF;
        RETURN OLD;
    END IF;
    IF NEW.state = 'joining' AND OLD.state <> 'joining' THEN
        RAISE EXCEPTION 'a vault becomes joining only when it is created' USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.state = 'joining' AND NEW.state NOT IN ('joining', 'joined') THEN
        RAISE EXCEPTION 'a joining vault leaves joining only to become joined' USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.state = 'joined' AND OLD.state <> 'joined' AND (OLD.state <> 'joining' OR NOT EXISTS (
        SELECT 1 FROM public.vault_invitations i
        WHERE i.vault_id = OLD.vault_id AND i.manager_decision IS NOT DISTINCT FROM 'accepted'
          AND i.revoked_at IS NULL)) THEN
        RAISE EXCEPTION 'a vault becomes joined only from joining, through a proposal its managers accepted'
            USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.state = 'joined' AND NEW.state <> 'joined' THEN
        RAISE EXCEPTION 'a joined vault stays joined' USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.membership = 'replaced' AND NEW.membership <> 'replaced' THEN
        RAISE EXCEPTION 'a seat given up is not taken back' USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.final_sequence < OLD.final_sequence THEN
        RAISE EXCEPTION 'the chain of a vault never shortens' USING ERRCODE = 'check_violation';
    END IF;
    IF (NEW.vault_hash, NEW.manifest_canonical, NEW.received_at, NEW.expires_at)
       IS DISTINCT FROM (OLD.vault_hash, OLD.manifest_canonical, OLD.received_at, OLD.expires_at) THEN
        IF NOT (OLD.state = 'joining' AND NEW.state = 'joining' AND NOT EXISTS (
            SELECT 1 FROM public.vault_invitations i
            WHERE i.vault_id = OLD.vault_id AND i.manager_decision IS NOT NULL)) THEN
            RAISE EXCEPTION 'the first version of a vault is immutable' USING ERRCODE = 'check_violation';
        END IF;
    ELSIF OLD.root_entry_canonical IS NOT NULL
          AND NEW.root_entry_canonical IS DISTINCT FROM OLD.root_entry_canonical THEN
        RAISE EXCEPTION 'the acceptances of a first version are written once' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER vaults_guard BEFORE DELETE OR UPDATE ON public.vaults FOR EACH ROW EXECUTE FUNCTION public.vaults_guard();

-- With the guard in place, the signer process may create a joining row with
-- its root entry, record how far the chain reaches and the node's seat,
-- replace the first version of an undecided joining row and delete such a
-- row. vaults_guard refuses every other use of these grants. The API records
-- the managers' decision on the first version.
GRANT SELECT ON TABLE public.vaults TO vks_signer_api;
GRANT SELECT,DELETE ON TABLE public.vaults TO vks_signer_signer;
GRANT INSERT(vault_id) ON TABLE public.vaults TO vks_signer_signer;
GRANT INSERT(vault_hash),UPDATE(vault_hash) ON TABLE public.vaults TO vks_signer_signer;
GRANT UPDATE(state) ON TABLE public.vaults TO vks_signer_api;
GRANT INSERT(state),UPDATE(state) ON TABLE public.vaults TO vks_signer_signer;
GRANT INSERT(manifest_canonical),UPDATE(manifest_canonical) ON TABLE public.vaults TO vks_signer_signer;
GRANT UPDATE(decision) ON TABLE public.vaults TO vks_signer_api;
GRANT UPDATE(decision_source) ON TABLE public.vaults TO vks_signer_api;
GRANT UPDATE(decision_artifact_bytes) ON TABLE public.vaults TO vks_signer_api;
GRANT UPDATE(decision_artifact_hash) ON TABLE public.vaults TO vks_signer_api;
GRANT INSERT(received_at),UPDATE(received_at) ON TABLE public.vaults TO vks_signer_signer;
GRANT INSERT(expires_at),UPDATE(expires_at) ON TABLE public.vaults TO vks_signer_signer;
GRANT UPDATE(decided_at) ON TABLE public.vaults TO vks_signer_api;
GRANT INSERT(created_at) ON TABLE public.vaults TO vks_signer_signer;
GRANT UPDATE(updated_at) ON TABLE public.vaults TO vks_signer_api;
GRANT INSERT(updated_at),UPDATE(updated_at) ON TABLE public.vaults TO vks_signer_signer;
GRANT UPDATE(final_sequence) ON TABLE public.vaults TO vks_signer_signer;
GRANT UPDATE(membership) ON TABLE public.vaults TO vks_signer_signer;
GRANT INSERT(root_entry_canonical),UPDATE(root_entry_canonical) ON TABLE public.vaults TO vks_signer_signer;


--
-- PostgreSQL database dump complete
--

-- The later versions of a vault: every version with a sequence of 1 and
-- above that the node stored. The first version is the vaults row itself.
--
-- status says where a version stands for this node:
--   provisional  an entry of a lineage that leads a joining node to a
--                proposal; bound_to_hash names the newest proposal that
--                uses it, entry_canonical the entry as it was signed;
--   pending      stored and undecided: awaiting the managers' decision, or,
--                once its deadline has come, the node's own rejection (an
--                expiry the node signed nothing for is recorded on the
--                invitation, not here);
--   removal_offer a version that removes this node, offered for its
--                managers to confirm;
--   final        accepted by all its participants, as the node verified;
--                entry_canonical holds the entry with those acceptances;
--   withdrawn    no longer able to become final; withdrawal_cause says why
--                (a verified rejection, a sibling that became final, or the
--                node's own rejection).
--
-- A revocation is not a status: an accepted version whose invitation carries
-- a revocation is withdrawn for this node. Rows that refer to a version also
-- name its vault, and reference the pair, so a version of one vault can never
-- be filed under another.
CREATE TABLE public.vault_versions (
    vault_hash text NOT NULL,
    vault_id uuid NOT NULL,
    sequence bigint NOT NULL,
    previous_vault_hash text NOT NULL,
    manifest_canonical bytea NOT NULL,
    status text NOT NULL,
    bound_to_hash text,
    entry_canonical bytea,
    withdrawal_cause text,
    expires_at timestamp with time zone NOT NULL,
    received_at timestamp with time zone NOT NULL,
    status_at timestamp with time zone NOT NULL,
    CONSTRAINT vault_versions_vault_hash_check CHECK (((char_length(vault_hash) = 71) AND ("left"(vault_hash, 7) = 'sha256:'::text))),
    CONSTRAINT vault_versions_previous_vault_hash_check CHECK (((char_length(previous_vault_hash) = 71) AND ("left"(previous_vault_hash, 7) = 'sha256:'::text))),
    CONSTRAINT vault_versions_bound_to_hash_check CHECK (((bound_to_hash IS NULL) OR ((char_length(bound_to_hash) = 71) AND ("left"(bound_to_hash, 7) = 'sha256:'::text)))),
    CONSTRAINT vault_versions_sequence_check CHECK (((sequence >= 1) AND (sequence <= 63))),
    CONSTRAINT vault_versions_manifest_canonical_check CHECK ((octet_length(manifest_canonical) > 0)),
    CONSTRAINT vault_versions_status_check CHECK ((status = ANY (ARRAY['provisional'::text, 'pending'::text, 'removal_offer'::text, 'final'::text, 'withdrawn'::text]))),
    CONSTRAINT vault_versions_withdrawal_cause_check CHECK (((withdrawal_cause IS NULL) OR (withdrawal_cause = ANY (ARRAY['rejected'::text, 'sibling_final'::text, 'own_rejection'::text])))),
    CONSTRAINT vault_versions_shape_check CHECK ((((status = ANY (ARRAY['final'::text, 'provisional'::text])) = (entry_canonical IS NOT NULL)) AND ((status = 'provisional'::text) = (bound_to_hash IS NOT NULL)) AND ((status = 'withdrawn'::text) = (withdrawal_cause IS NOT NULL))))
);

ALTER TABLE ONLY public.vault_versions
    ADD CONSTRAINT vault_versions_pkey PRIMARY KEY (vault_hash);

ALTER TABLE ONLY public.vault_versions
    ADD CONSTRAINT vault_versions_vault_id_vault_hash_key UNIQUE (vault_id, vault_hash);

ALTER TABLE ONLY public.vault_versions
    ADD CONSTRAINT vault_versions_vault_fkey FOREIGN KEY (vault_id) REFERENCES public.vaults(vault_id) ON DELETE RESTRICT;

CREATE UNIQUE INDEX vault_versions_one_final_per_depth_key ON public.vault_versions USING btree (vault_id, sequence) WHERE (status = 'final'::text);

COMMENT ON INDEX public.vault_versions_one_final_per_depth_key IS 'At most one final version per vault and sequence: the node''s chain does not fork.';

CREATE INDEX vault_versions_predecessor_idx ON public.vault_versions USING btree (vault_id, previous_vault_hash, received_at);

COMMENT ON INDEX public.vault_versions_predecessor_idx IS 'Serves the siblings of a previous version, oldest received first, for the bound on stored versions.';

-- A final version is part of the node's chain and is never deleted, whoever
-- asks. A version whose invitation carries a manager decision is kept by the
-- invitation: the invitation cannot be deleted and its foreign key restricts
-- the version. Provisional rows have no invitation and stay deletable; a
-- lineage that lost an entry no longer leads to its proposal, so finality is
-- refused rather than granted on a broken lineage.
--
-- final and withdrawn are terminal: a version in either keeps its status, so
-- the node's chain is never rewritten and a version it gave up is never
-- decided again. A final version keeps the entry it was made final with, the
-- acceptances it rests on. Every other status moves as the signer's
-- statements move it.
CREATE FUNCTION public.vault_versions_guard() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF OLD.status = 'final' THEN
            RAISE EXCEPTION 'a final vault version cannot be deleted' USING ERRCODE = 'check_violation';
        END IF;
        RETURN OLD;
    END IF;
    IF OLD.status IN ('final', 'withdrawn') AND NEW.status <> OLD.status THEN
        RAISE EXCEPTION 'a final or withdrawn vault version keeps its status' USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.status = 'final' AND NEW.entry_canonical IS DISTINCT FROM OLD.entry_canonical THEN
        RAISE EXCEPTION 'the entry of a final vault version does not change' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER vault_versions_guard BEFORE DELETE OR UPDATE ON public.vault_versions FOR EACH ROW EXECUTE FUNCTION public.vault_versions_guard();

-- The signer process stores versions and moves them; the API reads them. The
-- API records a manager's decision on the invitation, never on the version.
GRANT SELECT ON TABLE public.vault_versions TO vks_signer_api;
GRANT SELECT,DELETE ON TABLE public.vault_versions TO vks_signer_signer;
GRANT INSERT(vault_hash) ON TABLE public.vault_versions TO vks_signer_signer;
GRANT INSERT(vault_id) ON TABLE public.vault_versions TO vks_signer_signer;
GRANT INSERT(sequence) ON TABLE public.vault_versions TO vks_signer_signer;
GRANT INSERT(previous_vault_hash) ON TABLE public.vault_versions TO vks_signer_signer;
GRANT INSERT(manifest_canonical) ON TABLE public.vault_versions TO vks_signer_signer;
GRANT INSERT(status),UPDATE(status) ON TABLE public.vault_versions TO vks_signer_signer;
GRANT INSERT(bound_to_hash),UPDATE(bound_to_hash) ON TABLE public.vault_versions TO vks_signer_signer;
GRANT INSERT(entry_canonical),UPDATE(entry_canonical) ON TABLE public.vault_versions TO vks_signer_signer;
GRANT INSERT(withdrawal_cause),UPDATE(withdrawal_cause) ON TABLE public.vault_versions TO vks_signer_signer;
GRANT INSERT(expires_at) ON TABLE public.vault_versions TO vks_signer_signer;
GRANT INSERT(received_at) ON TABLE public.vault_versions TO vks_signer_signer;
GRANT INSERT(status_at),UPDATE(status_at) ON TABLE public.vault_versions TO vks_signer_signer;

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
    WHEN (manager_decision = 'accepted'::text) THEN 'accepted'::text
    WHEN ((manager_decision = 'rejected'::text) OR (node_rejected_at IS NOT NULL)) THEN 'rejected'::text
    WHEN (expired_at IS NOT NULL) THEN 'expired'::text
    ELSE 'pending'::text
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
    ADD CONSTRAINT vault_invitations_vault_fkey FOREIGN KEY (vault_id) REFERENCES public.vaults(vault_id) ON DELETE RESTRICT;

ALTER TABLE ONLY public.vault_invitations
    ADD CONSTRAINT vault_invitations_version_fkey FOREIGN KEY (vault_id, vault_hash) REFERENCES public.vault_versions(vault_id, vault_hash) ON DELETE RESTRICT;

CREATE INDEX vault_invitations_due_idx ON public.vault_invitations USING btree (expires_at, invitation_id) WHERE (state = 'pending'::text);

COMMENT ON INDEX public.vault_invitations_due_idx IS 'Serves the deadline sweep: invitations still pending, by deadline.';

CREATE INDEX vault_invitations_page_idx ON public.vault_invitations USING btree (received_at DESC, invitation_id DESC);

COMMENT ON INDEX public.vault_invitations_page_idx IS 'Serves deterministic manager invitation pages ordered by received time and identifier.';

CREATE INDEX vault_invitations_vault_idx ON public.vault_invitations USING btree (vault_id);

COMMENT ON INDEX public.vault_invitations_vault_idx IS 'Serves the invitations of one vault, read with its memory and by the vault guard.';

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
CREATE FUNCTION public.vault_invitations_guard() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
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
$$;

CREATE TRIGGER vault_invitations_guard BEFORE DELETE OR UPDATE ON public.vault_invitations FOR EACH ROW EXECUTE FUNCTION public.vault_invitations_guard();

-- The signer process inserts an invitation without any manager column and
-- writes only the node's own rejection, the expiry and the expiry notice. The
-- API writes only the managers' decision and revocation. Neither can write
-- the other's columns, and neither can write state.
GRANT SELECT ON TABLE public.vault_invitations TO vks_signer_api;
GRANT SELECT,DELETE ON TABLE public.vault_invitations TO vks_signer_signer;
GRANT INSERT(invitation_id) ON TABLE public.vault_invitations TO vks_signer_signer;
GRANT INSERT(vault_hash) ON TABLE public.vault_invitations TO vks_signer_signer;
GRANT INSERT(vault_id) ON TABLE public.vault_invitations TO vks_signer_signer;
GRANT UPDATE(manager_decision) ON TABLE public.vault_invitations TO vks_signer_api;
GRANT UPDATE(manager_artifact_bytes) ON TABLE public.vault_invitations TO vks_signer_api;
GRANT UPDATE(manager_artifact_hash) ON TABLE public.vault_invitations TO vks_signer_api;
GRANT UPDATE(manager_decided_at) ON TABLE public.vault_invitations TO vks_signer_api;
GRANT UPDATE(node_rejection_bytes) ON TABLE public.vault_invitations TO vks_signer_signer;
GRANT UPDATE(node_rejection_hash) ON TABLE public.vault_invitations TO vks_signer_signer;
GRANT UPDATE(node_rejected_at) ON TABLE public.vault_invitations TO vks_signer_signer;
GRANT UPDATE(revocation_artifact_bytes) ON TABLE public.vault_invitations TO vks_signer_api;
GRANT UPDATE(revocation_artifact_hash) ON TABLE public.vault_invitations TO vks_signer_api;
GRANT UPDATE(revoked_at) ON TABLE public.vault_invitations TO vks_signer_api;
GRANT UPDATE(expired_at) ON TABLE public.vault_invitations TO vks_signer_signer;
GRANT UPDATE(expiry_notice_canonical) ON TABLE public.vault_invitations TO vks_signer_signer;
GRANT UPDATE(expiry_notice_at) ON TABLE public.vault_invitations TO vks_signer_signer;
GRANT INSERT(expires_at) ON TABLE public.vault_invitations TO vks_signer_signer;
GRANT INSERT(received_at) ON TABLE public.vault_invitations TO vks_signer_signer;
GRANT INSERT(created_at) ON TABLE public.vault_invitations TO vks_signer_signer;
GRANT INSERT(updated_at),UPDATE(updated_at) ON TABLE public.vault_invitations TO vks_signer_signer;
GRANT UPDATE(updated_at) ON TABLE public.vault_invitations TO vks_signer_api;
