SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- root_entry_canonical keeps the first version of a vault together with the
-- acceptances of every participant, as the canonical lineage entry a
-- verified lineage carries it in (vault_versions.entry_canonical does the
-- same for later versions). Only a first version that names seats carries
-- acceptances, so the column stays empty for a first version of the first
-- layout, and for one of the second layout until a verified lineage brings
-- them. The node writes it only from a lineage it verified whose first entry
-- is the row's first version; the database holds the bytes, not that check.
-- The previous release's insert names neither the column nor a default, and
-- keeps working.
ALTER TABLE public.vaults
    ADD COLUMN root_entry_canonical bytea,
    ADD CONSTRAINT vaults_root_entry_canonical_check CHECK (((root_entry_canonical IS NULL) OR (octet_length(root_entry_canonical) > 0)));

-- vaults_guard gains one rule: the root entry is written once. It goes from
-- empty to a value and keeps that value, whoever writes, except on a row
-- whose first version changes in the same statement, which the rule above
-- it admits only for a joining row whose managers have decided nothing: the
-- entry follows the first version it belongs to, and may be emptied with it.
-- Every other rule is unchanged.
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
    ELSIF OLD.root_entry_canonical IS NOT NULL
          AND NEW.root_entry_canonical IS DISTINCT FROM OLD.root_entry_canonical THEN
        RAISE EXCEPTION 'the acceptances of a first version are written once' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$function$;

-- With the guard in place, the signer process may create a joining row with
-- the root entry and write it on any row; the API role gets nothing on it.
GRANT INSERT(root_entry_canonical), UPDATE(root_entry_canonical) ON TABLE public.vaults TO vks_signer_signer;
