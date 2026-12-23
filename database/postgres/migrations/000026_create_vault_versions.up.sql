SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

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
-- a revocation is withdrawn for this node.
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
    CONSTRAINT vault_versions_shape_check CHECK ((
        ((status = ANY (ARRAY['final'::text, 'provisional'::text])) = (entry_canonical IS NOT NULL))
        AND ((status = 'provisional'::text) = (bound_to_hash IS NOT NULL))
        AND ((status = 'withdrawn'::text) = (withdrawal_cause IS NOT NULL))))
);

ALTER TABLE ONLY public.vault_versions
    ADD CONSTRAINT vault_versions_pkey PRIMARY KEY (vault_hash);

-- A version names the vault it belongs to. Rows that refer to a version also
-- name its vault, and reference the pair, so a version of one vault can never
-- be filed under another.
ALTER TABLE ONLY public.vault_versions
    ADD CONSTRAINT vault_versions_vault_id_vault_hash_key UNIQUE (vault_id, vault_hash);

ALTER TABLE ONLY public.vault_versions
    ADD CONSTRAINT vault_versions_vault_fkey FOREIGN KEY (vault_id) REFERENCES public.vaults(vault_id) ON DELETE RESTRICT;

-- One final version per depth: the node's chain of a vault never forks.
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
CREATE FUNCTION public.vault_versions_guard() RETURNS trigger LANGUAGE plpgsql AS $function$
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
$function$;

CREATE TRIGGER vault_versions_guard BEFORE UPDATE OR DELETE ON public.vault_versions FOR EACH ROW EXECUTE FUNCTION public.vault_versions_guard();

-- The signer process stores versions and moves them; the API reads them. The
-- API records a manager's decision on the invitation, never on the version.
GRANT SELECT ON TABLE public.vault_versions TO vks_signer_api;
GRANT SELECT, DELETE ON TABLE public.vault_versions TO vks_signer_signer;
GRANT INSERT(vault_hash, vault_id, sequence, previous_vault_hash, manifest_canonical, status, bound_to_hash, entry_canonical, withdrawal_cause, expires_at, received_at, status_at) ON TABLE public.vault_versions TO vks_signer_signer;
GRANT UPDATE(status), UPDATE(entry_canonical), UPDATE(withdrawal_cause), UPDATE(bound_to_hash), UPDATE(status_at) ON TABLE public.vault_versions TO vks_signer_signer;
