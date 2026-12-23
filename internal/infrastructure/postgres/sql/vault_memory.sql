-- What the node remembers about a vault beyond its versions.

-- name: VaultKnownParticipantSelectByVault :many
SELECT *
FROM vault_known_participants
WHERE vault_id = sqlc.arg('vault_id')
ORDER BY signer_id, source_vault_hash;

-- name: VaultKnownParticipantInsert :exec
INSERT INTO vault_known_participants (
    vault_id,
    signer_id,
    identity_fingerprint,
    encryption_fingerprint,
    seat,
    origin,
    source_vault_hash,
    previous_vault_hash,
    recorded_at
) VALUES (
    sqlc.arg('vault_id'),
    sqlc.arg('signer_id'),
    sqlc.arg('identity_fingerprint'),
    sqlc.arg('encryption_fingerprint'),
    sqlc.arg('seat'),
    sqlc.arg('origin'),
    sqlc.arg('source_vault_hash'),
    sqlc.narg('previous_vault_hash'),
    sqlc.arg('recorded_at')
)
ON CONFLICT DO NOTHING;

-- name: VaultRemovedParticipantSelectByVault :many
SELECT *
FROM vault_removed_participants
WHERE vault_id = sqlc.arg('vault_id')
ORDER BY signer_id;

-- The first record of a removal is kept: a removed participant stays removed
-- by the version that removed it first.
-- name: VaultRemovedParticipantInsert :exec
INSERT INTO vault_removed_participants (
    vault_id,
    signer_id,
    identity_fingerprint,
    encryption_fingerprint,
    removed_by_vault_hash,
    recorded_at
) VALUES (
    sqlc.arg('vault_id'),
    sqlc.arg('signer_id'),
    sqlc.arg('identity_fingerprint'),
    sqlc.arg('encryption_fingerprint'),
    sqlc.arg('removed_by_vault_hash'),
    sqlc.arg('recorded_at')
)
ON CONFLICT DO NOTHING;

-- name: VaultConflictSelectByVault :many
SELECT *
FROM vault_conflicts
WHERE vault_id = sqlc.arg('vault_id')
ORDER BY recorded_at, own_vault_hash, conflicting_vault_hash;

-- name: VaultConflictSelectAll :many
SELECT *
FROM vault_conflicts
ORDER BY vault_id, recorded_at, own_vault_hash, conflicting_vault_hash;

-- A conflict is recorded while the vault holds fewer than the bound; a pair
-- already recorded is not recorded again.
-- name: VaultConflictInsert :execrows
INSERT INTO vault_conflicts (
    vault_id,
    own_vault_hash,
    conflicting_vault_hash,
    own_entry_canonical,
    conflicting_entry_canonical,
    recorded_at
)
SELECT sqlc.arg('vault_id'),
       sqlc.arg('own_vault_hash'),
       sqlc.arg('conflicting_vault_hash'),
       sqlc.arg('own_entry_canonical'),
       sqlc.arg('conflicting_entry_canonical'),
       sqlc.arg('recorded_at')
WHERE (SELECT count(*) FROM vault_conflicts AS c WHERE c.vault_id = sqlc.arg('vault_id')) < sqlc.arg('bound')::bigint
ON CONFLICT DO NOTHING;

-- name: VaultRemovalRecordSelectByVault :many
SELECT *
FROM vault_removal_records
WHERE vault_id = sqlc.arg('vault_id')
ORDER BY previous_vault_hash;

-- At most one per previous version: a second is not recorded.
-- name: VaultRemovalRecordInsert :execrows
INSERT INTO vault_removal_records (
    vault_id,
    previous_vault_hash,
    removing_vault_hash,
    recorded_at
) VALUES (
    sqlc.arg('vault_id'),
    sqlc.arg('previous_vault_hash'),
    sqlc.arg('removing_vault_hash'),
    sqlc.arg('recorded_at')
)
ON CONFLICT DO NOTHING;

-- name: VaultRemovalRecordDelete :execrows
DELETE FROM vault_removal_records
WHERE vault_id = sqlc.arg('vault_id')
  AND removing_vault_hash = sqlc.arg('removing_vault_hash');

-- name: VaultHashOnlySelectByVault :many
SELECT *
FROM vault_hash_only_acceptances
WHERE vault_id = sqlc.arg('vault_id')
ORDER BY vault_hash;

-- name: VaultHashOnlyInsert :exec
INSERT INTO vault_hash_only_acceptances (
    vault_id,
    vault_hash,
    sequence,
    acceptance_bytes,
    recorded_at
) VALUES (
    sqlc.arg('vault_id'),
    sqlc.arg('vault_hash'),
    sqlc.narg('sequence'),
    sqlc.arg('acceptance_bytes'),
    sqlc.arg('recorded_at')
)
ON CONFLICT DO NOTHING;

-- The depth of a version known only by hash is filled once, when a manifest
-- with that hash is seen, and only in the vault the caller locked: a hash is
-- no vault's own until a manifest names it, so another vault's row with the
-- same hash is never touched.
-- name: VaultHashOnlySetSequence :execrows
UPDATE vault_hash_only_acceptances
SET sequence = sqlc.arg('sequence')
WHERE vault_id = sqlc.arg('vault_id')
  AND vault_hash = sqlc.arg('vault_hash')
  AND sequence IS NULL;

-- name: VaultHashOnlyDelete :execrows
DELETE FROM vault_hash_only_acceptances
WHERE vault_id = sqlc.arg('vault_id')
  AND vault_hash = sqlc.arg('vault_hash');

-- Every acceptance known only by hash at one depth but the one kept.
-- name: VaultHashOnlyDeleteAtDepth :execrows
DELETE FROM vault_hash_only_acceptances
WHERE vault_id = sqlc.arg('vault_id')
  AND sequence = sqlc.arg('sequence')
  AND vault_hash <> sqlc.arg('except');

-- name: VaultPendingLineageUpsert :exec
INSERT INTO vault_pending_lineages (
    vault_id,
    last_vault_hash,
    lineage_canonical,
    received_at
) VALUES (
    sqlc.arg('vault_id'),
    sqlc.arg('last_vault_hash'),
    sqlc.arg('lineage_canonical'),
    sqlc.arg('received_at')
)
ON CONFLICT (vault_id) DO UPDATE
SET last_vault_hash = EXCLUDED.last_vault_hash,
    lineage_canonical = EXCLUDED.lineage_canonical,
    received_at = EXCLUDED.received_at;

-- Keeps the newest held lineages up to the bound, the one just held among
-- them, and deletes the rest, the oldest received first. It runs under the
-- held-lineage bound lock, so it never waits on a row: a row another unit
-- holds (it is deleting it) is passed over and not counted, and the count is
-- made good by the next call should that unit roll back.
-- name: VaultPendingLineageEvict :execrows
DELETE FROM vault_pending_lineages
WHERE vault_id IN (
    SELECT held.vault_id
    FROM vault_pending_lineages AS held
    ORDER BY (held.vault_id = sqlc.arg('keep')) DESC, held.received_at DESC, held.vault_id DESC
    OFFSET sqlc.arg('bound')::bigint
    FOR UPDATE SKIP LOCKED
);

-- Whether the lineage held for a vault is free to be replaced: none is held,
-- or the one held is now locked by this unit. False while another unit holds
-- the row (it is deleting it), which the caller does not wait for.
-- name: VaultPendingLineageLockOwn :one
SELECT NOT EXISTS (SELECT 1 FROM vault_pending_lineages AS held WHERE held.vault_id = sqlc.arg('vault_id'))
    OR EXISTS (
        SELECT 1 FROM (
            SELECT own.vault_id FROM vault_pending_lineages AS own
            WHERE own.vault_id = sqlc.arg('vault_id')
            FOR UPDATE SKIP LOCKED
        ) AS locked
    ) AS free;

-- name: VaultPendingLineageFind :one
SELECT *
FROM vault_pending_lineages
WHERE vault_id = sqlc.arg('vault_id');

-- name: VaultPendingLineageDelete :execrows
DELETE FROM vault_pending_lineages
WHERE vault_id = sqlc.arg('vault_id');
