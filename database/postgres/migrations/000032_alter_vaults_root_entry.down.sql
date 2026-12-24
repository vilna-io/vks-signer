SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- lint:safe-down the column holds only other participants' acceptances of first versions, which the lineages a hub relays carry again; the previous release neither reads nor writes it.
--
-- The signer's grants on the column are revoked and vaults_guard gets back
-- its previous body before the column goes, so no schema version holds the
-- grants without the rule that limits them, or a guard that names a column
-- the table no longer has.
REVOKE INSERT(root_entry_canonical), UPDATE(root_entry_canonical) ON TABLE public.vaults FROM vks_signer_signer;

CREATE OR REPLACE FUNCTION public.vaults_guard() RETURNS trigger LANGUAGE plpgsql AS $function$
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
    END IF;
    RETURN NEW;
END
$function$;

ALTER TABLE public.vaults
    DROP CONSTRAINT vaults_root_entry_canonical_check,
    DROP COLUMN root_entry_canonical;
