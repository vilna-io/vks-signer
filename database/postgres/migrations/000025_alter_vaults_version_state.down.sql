SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- The down refuses while any row says something the earlier schema cannot
-- hold: a joining or joined vault, a chain beyond the first version, a seat
-- given up or a restore mark. Past that check every dropped column holds its
-- default on every row, so dropping it loses nothing, and every remaining row
-- satisfies the restored constraints of the earlier schema.
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM public.vaults
        WHERE state IN ('joining', 'joined')
           OR final_sequence > 0
           OR membership <> 'member'
           OR restored_from_backup) THEN
        RAISE EXCEPTION 'vaults with later versions, a given-up seat or a restore mark prevent downgrade';
    END IF;
END;
$$;

REVOKE DELETE ON TABLE public.vaults FROM vks_signer_signer;
REVOKE UPDATE(vault_hash), UPDATE(manifest_canonical), UPDATE(received_at), UPDATE(expires_at) ON TABLE public.vaults FROM vks_signer_signer;
REVOKE UPDATE(final_sequence), UPDATE(membership), UPDATE(restored_from_backup) ON TABLE public.vaults FROM vks_signer_signer;

DROP FUNCTION public.vaults_guard();

ALTER TABLE public.vaults DROP CONSTRAINT vaults_expiry_check,
    ADD CONSTRAINT vaults_expiry_check CHECK ((expires_at > received_at));

ALTER TABLE public.vaults DROP CONSTRAINT vaults_lifecycle_shape_check,
    ADD CONSTRAINT vaults_lifecycle_shape_check CHECK ((
CASE state
    WHEN 'invited'::text THEN ((decision IS NULL) AND (decision_source IS NULL) AND (decision_artifact_bytes IS NULL) AND (decision_artifact_hash IS NULL) AND (decided_at IS NULL))
    WHEN 'expired'::text THEN ((decision IS NULL) AND (decision_source IS NULL) AND (decision_artifact_bytes IS NULL) AND (decision_artifact_hash IS NULL) AND (decided_at IS NULL))
    WHEN 'accepted'::text THEN ((decision = 'accepted'::text) AND (decision_source = 'manager'::text) AND (octet_length(decision_artifact_bytes) > 0) AND (decision_artifact_hash IS NOT NULL) AND (decided_at IS NOT NULL))
    WHEN 'rejected'::text THEN ((decision = 'rejected'::text) AND (decision_source = 'manager'::text) AND (octet_length(decision_artifact_bytes) > 0) AND (decision_artifact_hash IS NOT NULL) AND (decided_at IS NOT NULL))
    ELSE false
END IS TRUE));

ALTER TABLE public.vaults DROP CONSTRAINT vaults_state_check,
    ADD CONSTRAINT vaults_state_check CHECK ((state = ANY (ARRAY['invited'::text, 'accepted'::text, 'rejected'::text, 'expired'::text])));

ALTER TABLE public.vaults
    DROP CONSTRAINT vaults_final_sequence_shape_check,
    DROP CONSTRAINT vaults_membership_check,
    DROP CONSTRAINT vaults_final_sequence_check,
    DROP COLUMN restored_from_backup,
    DROP COLUMN membership,
    DROP COLUMN final_sequence;
