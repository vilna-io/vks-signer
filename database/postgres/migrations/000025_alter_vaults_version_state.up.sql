SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- The vaults row stays the record of a vault and of its first version: its
-- manifest, hash, window and the managers' decision on it. Later versions live
-- in vault_versions. The columns below say how far the node's chain of the
-- vault reaches (final_sequence, 0 while the first version is the current
-- final one), whether this node still holds a seat (membership) and whether
-- the vault was marked as restored from a backup.
--
-- Every new column has a default, so an insert that names only the columns
-- the previous release names keeps succeeding against this schema.
--
-- Two states are added. A node that joins a vault through a later version
-- creates its row in state joining: it holds the first version of the lineage
-- that leads to the proposal, and no decision of its own on that first
-- version. The row becomes joined when the proposal becomes final. Neither
-- state carries a decision on the first version, and neither is bound to the
-- first version's window, which this node was never invited to.
ALTER TABLE public.vaults
    ADD COLUMN final_sequence bigint DEFAULT 0 NOT NULL,
    ADD COLUMN membership text DEFAULT 'member' NOT NULL,
    ADD COLUMN restored_from_backup boolean DEFAULT false NOT NULL,
    ADD CONSTRAINT vaults_final_sequence_check CHECK (((final_sequence >= 0) AND (final_sequence <= 63))),
    ADD CONSTRAINT vaults_membership_check CHECK ((membership = ANY (ARRAY['member'::text, 'replaced'::text]))),
    ADD CONSTRAINT vaults_final_sequence_shape_check CHECK (((final_sequence = 0) OR (state = ANY (ARRAY['accepted'::text, 'joined'::text]))));

ALTER TABLE public.vaults DROP CONSTRAINT vaults_state_check,
    ADD CONSTRAINT vaults_state_check CHECK ((state = ANY (ARRAY['invited'::text, 'accepted'::text, 'rejected'::text, 'expired'::text, 'joining'::text, 'joined'::text])));

ALTER TABLE public.vaults DROP CONSTRAINT vaults_lifecycle_shape_check,
    ADD CONSTRAINT vaults_lifecycle_shape_check CHECK ((
CASE state
    WHEN 'invited'::text THEN ((decision IS NULL) AND (decision_source IS NULL) AND (decision_artifact_bytes IS NULL) AND (decision_artifact_hash IS NULL) AND (decided_at IS NULL))
    WHEN 'expired'::text THEN ((decision IS NULL) AND (decision_source IS NULL) AND (decision_artifact_bytes IS NULL) AND (decision_artifact_hash IS NULL) AND (decided_at IS NULL))
    WHEN 'accepted'::text THEN ((decision = 'accepted'::text) AND (decision_source = 'manager'::text) AND (octet_length(decision_artifact_bytes) > 0) AND (decision_artifact_hash IS NOT NULL) AND (decided_at IS NOT NULL))
    WHEN 'rejected'::text THEN ((decision = 'rejected'::text) AND (decision_source = 'manager'::text) AND (octet_length(decision_artifact_bytes) > 0) AND (decision_artifact_hash IS NOT NULL) AND (decided_at IS NOT NULL))
    WHEN 'joining'::text THEN ((decision IS NULL) AND (decision_source IS NULL) AND (decision_artifact_bytes IS NULL) AND (decision_artifact_hash IS NULL) AND (decided_at IS NULL))
    WHEN 'joined'::text THEN ((decision IS NULL) AND (decision_source IS NULL) AND (decision_artifact_bytes IS NULL) AND (decision_artifact_hash IS NULL) AND (decided_at IS NULL))
    ELSE false
END IS TRUE));

ALTER TABLE public.vaults DROP CONSTRAINT vaults_expiry_check,
    ADD CONSTRAINT vaults_expiry_check CHECK (((expires_at > received_at) OR (state = ANY (ARRAY['joining'::text, 'joined'::text]))));

-- vaults_guard keeps the first version of a vault as it was received, limits
-- what may be deleted, and makes a vault this node joins as a newcomer exist
-- only through a proposal its managers accepted:
--
--   * a row is created only as invited (a first version this node is invited
--     to) or joining (a newcomer's record of a proposal); a decided state is
--     reached only by an update that records the decision;
--   * a row becomes joining only when it is created, and leaves joining only
--     to become joined;
--   * a row becomes joined only from joining, and only while an invitation of
--     the vault carries the managers' acceptance; a joined row stays joined;
--   * only a joining row whose managers have decided nothing may be deleted:
--     a joining node may give up a proposal it only stored;
--   * the first version (hash, manifest, received and expiry times) never
--     changes, except on a joining row whose managers have decided nothing,
--     where a later lineage may replace the first version it was built on.
--
-- The trigger itself is created with vault_invitations, which it reads. A
-- PL/pgSQL body resolves the tables it names when it runs, not when it is
-- created.
CREATE FUNCTION public.vaults_guard() RETURNS trigger LANGUAGE plpgsql AS $function$
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.state NOT IN ('invited', 'joining') THEN
            RAISE EXCEPTION 'a vault is created only as invited or joining' USING ERRCODE = 'check_violation';
        END IF;
        RETURN NEW;
    END IF;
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
        WHERE i.vault_id = OLD.vault_id AND i.manager_decision IS NOT DISTINCT FROM 'accepted')) THEN
        RAISE EXCEPTION 'a vault becomes joined only from joining, through a proposal its managers accepted'
            USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.state = 'joined' AND NEW.state <> 'joined' THEN
        RAISE EXCEPTION 'a joined vault stays joined' USING ERRCODE = 'check_violation';
    END IF;
    IF (NEW.vault_hash, NEW.manifest_canonical, NEW.received_at, NEW.expires_at)
       IS DISTINCT FROM (OLD.vault_hash, OLD.manifest_canonical, OLD.received_at, OLD.expires_at) THEN
        IF NOT (OLD.state = 'joining' AND NEW.state = 'joining' AND NOT EXISTS (
            SELECT 1 FROM public.vault_invitations i
            WHERE i.vault_id = OLD.vault_id AND i.manager_decision IS NOT NULL)) THEN
            RAISE EXCEPTION 'the first version of a vault is immutable' USING ERRCODE = 'check_violation';
        END IF;
    END IF;
    RETURN NEW;
END
$function$;

-- The signer's grants on the new columns, on the first version's columns and
-- DELETE are given with the trigger, by the vault invitations migration, so
-- that no schema version holds them without the guard.
