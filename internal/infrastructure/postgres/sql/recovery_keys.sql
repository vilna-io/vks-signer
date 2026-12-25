-- The node's own recovery keys and the newest announcement it verified from
-- each other holder of a vault.

-- A key is stored once per vault and issue; a second insert of the issue is
-- the answer that the key exists. A public key used for another issue of the
-- vault is not swallowed: it fails the statement.
--
-- A vault the node is still joining has no final version for it, and the
-- eviction of undecided joining vaults (VaultDeleteUndecidedJoining in
-- vaults.sql) must not be blocked by a key: no key is stored for a joining
-- vault, or for a vault with no row. admitted says whether the vault was
-- one a key may be stored for.
-- name: RecoveryKeyInsert :one
WITH target AS (
    SELECT v.vault_id
    FROM vaults AS v
    WHERE v.vault_id = sqlc.arg('vault_id')
      AND v.state <> 'joining'
), stored AS (
    INSERT INTO recovery_keys (
        vault_id,
        issue,
        public_key,
        sealed_private_key,
        announcement_canonical,
        announcement_signature,
        created_at
    )
    SELECT target.vault_id,
           sqlc.arg('issue'),
           sqlc.arg('public_key'),
           sqlc.arg('sealed_private_key'),
           sqlc.arg('announcement_canonical'),
           sqlc.arg('announcement_signature'),
           sqlc.arg('created_at')
    FROM target
    ON CONFLICT (vault_id, issue) DO NOTHING
    RETURNING recovery_keys.vault_id
)
SELECT EXISTS (SELECT 1 FROM target) AS admitted,
       EXISTS (SELECT 1 FROM stored) AS written;

-- name: RecoveryKeyFindNewest :one
SELECT *
FROM recovery_keys
WHERE vault_id = sqlc.arg('vault_id')
ORDER BY issue DESC
LIMIT 1;

-- The node's own recovery key of a vault with one issue.
-- name: RecoveryKeyFindByIssue :one
SELECT *
FROM recovery_keys
WHERE vault_id = sqlc.arg('vault_id')
  AND issue = sqlc.arg('issue');

-- The issues of the node's own keys of a vault. The API reads it too, so it
-- names only the columns that role is granted.
-- name: RecoveryKeySelectIssues :many
SELECT issue
FROM recovery_keys
WHERE vault_id = sqlc.arg('vault_id')
ORDER BY issue;

-- One page of the vaults the node holds a seat in through a final version and
-- has no recovery key for: the first version accepted, or a later one
-- joined, the seat not given up and the vault not restored from a backup.
-- The page starts after a vault id, ascending by id; the zero id starts from
-- the first vault.
-- name: RecoveryKeySelectVaultsWithout :many
SELECT a.vault_id
FROM vaults AS a
WHERE a.state IN ('accepted', 'joined')
  AND a.membership = 'member'
  AND NOT a.restored_from_backup
  AND NOT EXISTS (SELECT 1 FROM recovery_keys AS k WHERE k.vault_id = a.vault_id)
  AND a.vault_id > sqlc.arg('after')
ORDER BY a.vault_id
LIMIT sqlc.arg('page_limit')::bigint;

-- One page of the vaults the node holds a key for, after a vault id; the
-- caller reads the pages in turn.
-- name: RecoveryKeySelectVaultsWith :many
SELECT DISTINCT vault_id
FROM recovery_keys
WHERE vault_id > sqlc.arg('after')
ORDER BY vault_id
LIMIT sqlc.arg('page_limit')::bigint;

-- name: RecoveryKeySeenSelectByVault :many
SELECT *
FROM recovery_keys_seen
WHERE vault_id = sqlc.arg('vault_id')
ORDER BY signer_id;

-- The held issues of every announcement seen in a vault. The API reads it,
-- so it names only the columns that role is granted.
-- name: RecoveryKeySeenSelectHeld :many
SELECT signer_id, held_issues
FROM recovery_keys_seen
WHERE vault_id = sqlc.arg('vault_id')
ORDER BY signer_id;

-- One row per vault and signer: an announcement of the same or a higher
-- issue replaces the row in place; a lower issue writes nothing, so the
-- replay bound never moves back. A recorded conflict is never cleared.
--
-- As for RecoveryKeyInsert, nothing is recorded for a joining vault or a
-- vault with no row (VaultDeleteUndecidedJoining in vaults.sql).
-- name: RecoveryKeySeenUpsert :one
WITH target AS (
    SELECT v.vault_id
    FROM vaults AS v
    WHERE v.vault_id = sqlc.arg('vault_id')
      AND v.state <> 'joining'
), stored AS (
    INSERT INTO recovery_keys_seen (
        vault_id,
        signer_id,
        issue,
        public_key,
        held_issues,
        announcement_canonical,
        announcement_signature,
        raised_at,
        conflict_recorded_at,
        updated_at
    )
    SELECT target.vault_id,
           sqlc.arg('signer_id'),
           sqlc.arg('issue'),
           sqlc.arg('public_key'),
           sqlc.arg('held_issues'),
           sqlc.arg('announcement_canonical'),
           sqlc.arg('announcement_signature'),
           sqlc.arg('raised_at'),
           sqlc.narg('conflict_recorded_at'),
           sqlc.arg('updated_at')
    FROM target
    ON CONFLICT (vault_id, signer_id) DO UPDATE
    SET issue = EXCLUDED.issue,
        public_key = EXCLUDED.public_key,
        held_issues = EXCLUDED.held_issues,
        announcement_canonical = EXCLUDED.announcement_canonical,
        announcement_signature = EXCLUDED.announcement_signature,
        raised_at = EXCLUDED.raised_at,
        conflict_recorded_at = COALESCE(recovery_keys_seen.conflict_recorded_at, EXCLUDED.conflict_recorded_at),
        updated_at = EXCLUDED.updated_at
    WHERE recovery_keys_seen.issue <= EXCLUDED.issue
    RETURNING recovery_keys_seen.vault_id
)
SELECT EXISTS (SELECT 1 FROM target) AS admitted,
       EXISTS (SELECT 1 FROM stored) AS written;

-- A conflict is recorded once per vault and signer.
-- name: RecoveryKeySeenMarkConflict :execrows
UPDATE recovery_keys_seen
SET conflict_recorded_at = sqlc.arg('recorded_at'),
    updated_at = sqlc.arg('recorded_at')
WHERE vault_id = sqlc.arg('vault_id')
  AND signer_id = sqlc.arg('signer_id')
  AND conflict_recorded_at IS NULL;
