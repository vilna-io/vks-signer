-- The root entry is set only on the joining row of a vault whose first
-- version names seats, from the lineage the node verified; an invitation is
-- inserted without it.
-- name: VaultInsert :one
INSERT INTO vaults (
    vault_id,
    vault_hash,
    state,
    manifest_canonical,
    root_entry_canonical,
    received_at,
    expires_at,
    created_at,
    updated_at
) VALUES (
    sqlc.arg('vault_id'),
    sqlc.arg('vault_hash'),
    sqlc.arg('state'),
    sqlc.arg('manifest_canonical'),
    sqlc.narg('root_entry_canonical'),
    sqlc.arg('received_at'),
    sqlc.arg('expires_at'),
    sqlc.arg('created_at'),
    sqlc.arg('updated_at')
)
ON CONFLICT DO NOTHING
RETURNING *;

-- name: VaultFindByVaultID :one
SELECT *
FROM vaults
WHERE vault_id = sqlc.arg('vault_id');

-- name: VaultFindByVaultHash :one
SELECT *
FROM vaults
WHERE vault_hash = sqlc.arg('vault_hash');

-- The vault row lock serialises every unit of work on one vault, and holds
-- back a delete of the row or a change of its key. It does not hold back an
-- insert of a row that references the vault: such an insert takes the key
-- share lock, which this one leaves free, so an account admitted under the
-- settings row lock never waits on a unit that holds the vault row and then
-- waits on the settings row.
-- name: VaultGetLockByVaultID :one
SELECT *
FROM vaults
WHERE vault_id = sqlc.arg('vault_id')
FOR NO KEY UPDATE;

-- name: VaultUpdateDecision :execrows
UPDATE vaults
SET state = sqlc.arg('state'),
    decision = sqlc.arg('decision'),
    decision_source = sqlc.arg('decision_source'),
    decision_artifact_bytes = sqlc.arg('decision_artifact_bytes'),
    decision_artifact_hash = sqlc.arg('decision_artifact_hash'),
    decided_at = sqlc.arg('decided_at'),
    updated_at = sqlc.arg('updated_at')
WHERE vault_id = sqlc.arg('vault_id');

-- The managers' vault list and its total. A vault this node is only joining
-- through a later version is not one of its vaults: it is listed only through
-- the invitations to its proposals, whatever states the filter names.
-- name: VaultSelectAll :many
SELECT *
FROM vaults
WHERE state <> 'joining'
  AND (coalesce(cardinality(sqlc.arg('states')::text[]), 0) = 0 OR state = ANY(sqlc.arg('states')::text[]))
ORDER BY
    CASE WHEN sqlc.arg('order_by')::text = 'received_at' AND NOT sqlc.arg('order_desc')::boolean
        THEN received_at END ASC,
    CASE WHEN sqlc.arg('order_by')::text = 'received_at' AND sqlc.arg('order_desc')::boolean
        THEN received_at END DESC,
    CASE WHEN sqlc.arg('order_by')::text = 'expires_at' AND NOT sqlc.arg('order_desc')::boolean
        THEN expires_at END ASC,
    CASE WHEN sqlc.arg('order_by')::text = 'expires_at' AND sqlc.arg('order_desc')::boolean
        THEN expires_at END DESC,
    CASE WHEN sqlc.arg('order_by')::text = 'state' AND NOT sqlc.arg('order_desc')::boolean
        THEN state END ASC,
    CASE WHEN sqlc.arg('order_by')::text = 'state' AND sqlc.arg('order_desc')::boolean
        THEN state END DESC,
    CASE WHEN NOT sqlc.arg('order_desc')::boolean THEN vault_id END ASC,
    CASE WHEN sqlc.arg('order_desc')::boolean THEN vault_id END DESC
LIMIT sqlc.arg('page_limit')::bigint OFFSET sqlc.arg('page_offset')::bigint;

-- name: VaultCount :one
SELECT count(*)
FROM vaults
WHERE state <> 'joining'
  AND (coalesce(cardinality(sqlc.arg('states')::text[]), 0) = 0 OR state = ANY(sqlc.arg('states')::text[]));

-- The sweep half of the expiry rule: an invitation whose window elapsed
-- without a manager decision expires in the database, not only in the code
-- that judges wall-clock time. The decision columns stay empty, which is the
-- shape vaults_lifecycle_shape_check demands of the expired state.
--
-- One call retires at most batch_limit invitations, the longest overdue first,
-- under SKIP LOCKED for the reasons TransactionExpireSweep gives.
-- name: VaultExpireSweep :execrows
UPDATE vaults
SET state = 'expired',
    updated_at = sqlc.arg('now')
WHERE vault_id IN (
    SELECT due.vault_id
    FROM vaults AS due
    WHERE due.state = 'invited'
      AND due.expires_at <= sqlc.arg('now')
    ORDER BY due.expires_at, due.vault_id
    LIMIT sqlc.arg('batch_limit')::bigint
    FOR UPDATE SKIP LOCKED
);

-- The vaults marked as restored whose lineage the node asks for. A vault the
-- node gave up its seat in is left out: the node has nothing to learn there.
-- name: VaultSelectRestored :many
SELECT vault_id
FROM vaults
WHERE restored_from_backup
  AND membership <> 'replaced'
ORDER BY vault_id;

-- The node's chain grows one version at a time, and only onto a final
-- version the node stored at that depth.
-- name: VaultAdvanceFinal :execrows
UPDATE vaults
SET final_sequence = sqlc.arg('sequence')::bigint,
    updated_at = sqlc.arg('updated_at')
WHERE vaults.vault_id = sqlc.arg('vault_id')
  AND vaults.state IN ('accepted', 'joined')
  AND vaults.final_sequence = sqlc.arg('sequence')::bigint - 1
  AND EXISTS (
      SELECT 1 FROM vault_versions AS v
      WHERE v.vault_id = sqlc.arg('vault_id')
        AND v.sequence = sqlc.arg('sequence')::bigint
        AND v.status = 'final');

-- A joining vault joins the node's chain at the depth of the proposal that
-- became final: state and depth move together, as the vaults constraints
-- require, and only while an invitation of the vault carries the managers'
-- acceptance and no revocation, as the vaults guard requires.
-- name: VaultJoinChain :execrows
UPDATE vaults
SET state = 'joined',
    final_sequence = sqlc.arg('sequence')::bigint,
    updated_at = sqlc.arg('updated_at')
WHERE vaults.vault_id = sqlc.arg('vault_id')
  AND vaults.state = 'joining'
  AND vaults.final_sequence = 0
  AND EXISTS (
      SELECT 1 FROM vault_versions AS v
      WHERE v.vault_id = sqlc.arg('vault_id')
        AND v.sequence = sqlc.arg('sequence')::bigint
        AND v.status = 'final')
  AND EXISTS (
      SELECT 1 FROM vault_versions AS v
      JOIN vault_invitations AS i ON i.vault_hash = v.vault_hash
      WHERE v.vault_id = sqlc.arg('vault_id')
        AND i.manager_decision = 'accepted'
        AND i.revoked_at IS NULL);

-- The joining vaults whose managers decided nothing and that the node did
-- not reject anything in: no decision of either kind on any invitation, no
-- removal record and no acceptance known only by hash.
-- name: VaultCountUndecidedJoining :one
SELECT count(*)
FROM vaults AS a
WHERE a.state = 'joining'
  AND NOT EXISTS (
      SELECT 1
      FROM vault_versions AS v
      JOIN vault_invitations AS i ON i.vault_hash = v.vault_hash
      WHERE v.vault_id = a.vault_id
        AND (i.manager_decision IS NOT NULL OR i.node_rejected_at IS NOT NULL OR i.revoked_at IS NOT NULL))
  AND NOT EXISTS (SELECT 1 FROM vault_removal_records AS r WHERE r.vault_id = a.vault_id)
  AND NOT EXISTS (SELECT 1 FROM vault_hash_only_acceptances AS h WHERE h.vault_id = a.vault_id);

-- The oldest created of those vaults; its row is locked, and a vault another
-- transaction holds, or this call already tried and kept, is passed over.
-- name: VaultUndecidedJoiningVictim :one
SELECT a.vault_id
FROM vaults AS a
WHERE a.state = 'joining'
  AND NOT EXISTS (
      SELECT 1
      FROM vault_versions AS v
      JOIN vault_invitations AS i ON i.vault_hash = v.vault_hash
      WHERE v.vault_id = a.vault_id
        AND (i.manager_decision IS NOT NULL OR i.node_rejected_at IS NOT NULL OR i.revoked_at IS NOT NULL))
  AND NOT EXISTS (SELECT 1 FROM vault_removal_records AS r WHERE r.vault_id = a.vault_id)
  AND NOT EXISTS (SELECT 1 FROM vault_hash_only_acceptances AS h WHERE h.vault_id = a.vault_id)
  AND NOT (a.vault_id::text = ANY (sqlc.arg('tried')::text[]))
ORDER BY a.created_at, a.vault_id
LIMIT 1
FOR UPDATE OF a SKIP LOCKED;

-- Deletes a joining vault whole (its invitations, versions and held lineage,
-- then the row), checking again, once its row is locked, that it is still
-- joining and carries no decision of either kind.
--
-- The recovery keys, announcements seen, backup accounts and account
-- acceptances reference the vault with RESTRICT, so a row of theirs would
-- block this deletion. Their writes (RecoveryKeyInsert, RecoveryKeySeenUpsert
-- in recovery_keys.sql, BackupAccountUpsert in backup.sql and
-- AccountAcceptanceRaise in account_acceptances.sql) refuse every joining
-- vault, decided or not: a decision that spares a vault here (a removal
-- record, an acceptance known only by hash) can be deleted again. Should
-- this statement ever delete a vault in another state, change those writes
-- with it.
-- name: VaultDeleteUndecidedJoining :execrows
WITH target AS (
    SELECT a.vault_id
    FROM vaults AS a
    WHERE a.vault_id = sqlc.arg('vault_id')
      AND a.state = 'joining'
      AND NOT EXISTS (
          SELECT 1
          FROM vault_versions AS v
          JOIN vault_invitations AS i ON i.vault_hash = v.vault_hash
          WHERE v.vault_id = a.vault_id
            AND (i.manager_decision IS NOT NULL OR i.node_rejected_at IS NOT NULL OR i.revoked_at IS NOT NULL))
      AND NOT EXISTS (SELECT 1 FROM vault_removal_records AS r WHERE r.vault_id = a.vault_id)
      AND NOT EXISTS (SELECT 1 FROM vault_hash_only_acceptances AS h WHERE h.vault_id = a.vault_id)
), invitations AS (
    DELETE FROM vault_invitations
    WHERE vault_invitations.vault_id IN (SELECT target.vault_id FROM target)
    RETURNING vault_invitations.vault_hash
), versions AS (
    DELETE FROM vault_versions
    WHERE vault_versions.vault_id IN (SELECT target.vault_id FROM target)
    RETURNING vault_versions.vault_hash
), lineage AS (
    -- A held lineage is written without the vault lock, so another unit may
    -- hold its row; this statement runs under a bound lock and passes over
    -- such a row rather than wait for it. A lineage left behind is one for a
    -- vault with no row, which the held lineages admit and bound.
    DELETE FROM vault_pending_lineages
    WHERE vault_pending_lineages.vault_id IN (
        SELECT held.vault_id FROM vault_pending_lineages AS held
        WHERE held.vault_id IN (SELECT target.vault_id FROM target)
        FOR UPDATE SKIP LOCKED)
    RETURNING vault_pending_lineages.vault_id
)
DELETE FROM vaults
WHERE vaults.vault_id IN (SELECT target.vault_id FROM target);

-- A joining vault whose managers decided nothing takes a different first
-- version, with the root entry of that version (empty for a first version of
-- the first layout), and loses every lineage entry it stored on the previous
-- one.
-- "Decided" means a manager decision on one of its invitations: that is when
-- the managers anchored the first version. The eviction statements spare more
-- (removal records, acceptances known only by hash), because they delete the
-- vault, and with it those decisions, rather than replace its root.
--
-- A proposal the node rejected on its own rests on the first version and the
-- lineage entries it was judged on, and the node keeps that rejection until
-- both the proposal's deadline and the rejection lie at or before the cutoff
-- (the caller's clock less the retention; the eviction statements use the
-- same cutoff). While one is kept the first version is not replaced. Once
-- none is, those proposals go with their invitations together with the
-- lineage entries: past the cutoff a forgotten rejection can no longer be
-- followed by an acceptance of the same version. A proposal with no decision
-- of either kind is given up by the caller before this statement.
-- name: VaultReplaceJoiningRoot :one
WITH replaced AS (
    UPDATE vaults
    SET vault_hash = sqlc.arg('vault_hash'),
        manifest_canonical = sqlc.arg('manifest_canonical'),
        root_entry_canonical = sqlc.narg('root_entry_canonical'),
        received_at = sqlc.arg('updated_at'),
        expires_at = sqlc.arg('expires_at'),
        updated_at = sqlc.arg('updated_at')
    WHERE vaults.vault_id = sqlc.arg('vault_id')
      AND vaults.state = 'joining'
      AND vaults.vault_hash <> sqlc.arg('vault_hash')
      AND NOT EXISTS (
          SELECT 1 FROM vault_versions AS v
          JOIN vault_invitations AS i ON i.vault_hash = v.vault_hash
          WHERE v.vault_id = sqlc.arg('vault_id')
            AND i.manager_decision IS NOT NULL)
      AND NOT EXISTS (
          SELECT 1 FROM vault_versions AS v
          JOIN vault_invitations AS i ON i.vault_hash = v.vault_hash
          WHERE v.vault_id = sqlc.arg('vault_id')
            AND i.node_rejected_at IS NOT NULL
            AND NOT (v.expires_at <= sqlc.arg('cutoff') AND i.node_rejected_at <= sqlc.arg('cutoff')))
    RETURNING vaults.vault_id
), forgotten AS (
    DELETE FROM vault_invitations
    WHERE vault_invitations.vault_id IN (SELECT replaced.vault_id FROM replaced)
      AND vault_invitations.node_rejected_at IS NOT NULL
      AND vault_invitations.manager_decision IS NULL
    RETURNING vault_invitations.vault_hash
), dropped AS (
    DELETE FROM vault_versions
    WHERE vault_versions.vault_id IN (SELECT replaced.vault_id FROM replaced)
      AND (vault_versions.status = 'provisional'
           OR vault_versions.vault_hash IN (SELECT forgotten.vault_hash FROM forgotten))
    RETURNING vault_versions.vault_hash
)
SELECT count(*) FROM replaced;

-- The acceptances of the vault's first version, written once: only while
-- the row holds none, only for the first version the row holds, and only in
-- a vault the node takes part in (accepted, or joined through a later
-- version). An invitation still open, rejected or expired keeps none, and a
-- joining row takes its entry with its first version, never here. A later
-- entry of the same first version with other bytes changes nothing. The
-- row's first version is returned whether or not it was written, so that the
-- caller tells an entry of another first version (or no row) from one that
-- came second.
-- name: VaultSetRootEntry :one
WITH target AS (
    SELECT vaults.vault_hash
    FROM vaults
    WHERE vaults.vault_id = sqlc.arg('vault_id')
), written AS (
    UPDATE vaults
    SET root_entry_canonical = sqlc.arg('root_entry_canonical'),
        updated_at = sqlc.arg('updated_at')
    WHERE vaults.vault_id = sqlc.arg('vault_id')
      AND vaults.vault_hash = sqlc.arg('vault_hash')
      AND vaults.state IN ('accepted', 'joined')
      AND vaults.root_entry_canonical IS NULL
    RETURNING vaults.vault_id
)
SELECT target.vault_hash FROM target;

-- A seat given up stays given up.
-- name: VaultSetMembership :execrows
UPDATE vaults
SET membership = sqlc.arg('membership'),
    updated_at = sqlc.arg('updated_at')
WHERE vault_id = sqlc.arg('vault_id')
  AND membership <> sqlc.arg('membership')
  AND membership <> 'replaced';

-- name: VaultSetRestoredFromBackup :execrows
UPDATE vaults
SET restored_from_backup = sqlc.arg('restored_from_backup'),
    updated_at = sqlc.arg('updated_at')
WHERE vault_id = sqlc.arg('vault_id')
  AND restored_from_backup <> sqlc.arg('restored_from_backup');

-- The node-wide bounds (undecided joining vaults, the node's own rejections
-- in joining vaults, held lineages) count rows across vaults, so the vault
-- lock does not order two writers of one bound. Each bound has a transaction
-- lock of its own, taken before it counts.
-- name: VaultBoundLock :exec
SELECT pg_advisory_xact_lock(sqlc.arg('lock_key')::bigint);
