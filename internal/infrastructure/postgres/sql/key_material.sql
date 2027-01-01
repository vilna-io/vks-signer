-- Every key share the node holds of an account, one per key epoch.

-- name: KeyMaterialInsert :one
INSERT INTO key_material (
    account_id,
    key_epoch,
    state,
    attempt_id,
    sealed_bytes,
    sealed_hash,
    public_key,
    own_public_share,
    suite,
    created_at,
    updated_at
) VALUES (
    sqlc.arg('account_id'),
    sqlc.arg('key_epoch'),
    sqlc.arg('state'),
    sqlc.arg('attempt_id'),
    sqlc.arg('sealed_bytes'),
    sqlc.arg('sealed_hash'),
    sqlc.arg('public_key'),
    sqlc.arg('own_public_share'),
    sqlc.arg('suite'),
    sqlc.arg('created_at'),
    sqlc.arg('updated_at')
)
ON CONFLICT (account_id, key_epoch) DO NOTHING
RETURNING *;

-- name: KeyMaterialFindByAccountIDAndKeyEpoch :one
SELECT *
FROM key_material
WHERE account_id = sqlc.arg('account_id')
  AND key_epoch = sqlc.arg('key_epoch');

-- FOR NO KEY UPDATE, as the account row lock (accounts.sql): no update of
-- the row changes its key.
-- name: KeyMaterialGetLockByAccountIDAndKeyEpoch :one
SELECT *
FROM key_material
WHERE account_id = sqlc.arg('account_id')
  AND key_epoch = sqlc.arg('key_epoch')
FOR NO KEY UPDATE;

-- name: KeyMaterialUpdateState :execrows
UPDATE key_material
SET state = sqlc.arg('state'),
    updated_at = sqlc.arg('updated_at')
WHERE account_id = sqlc.arg('account_id')
  AND key_epoch = sqlc.arg('key_epoch');

-- Erases the pending share of the account, if any: a share no run will
-- finish, the admission of a new run or the closure of the account.
-- name: KeyMaterialDeletePending :execrows
DELETE FROM key_material
WHERE account_id = sqlc.arg('account_id')
  AND state = 'pending';

-- Erases every share of the account below the key epoch the switch takes.
-- name: KeyMaterialDeleteBelow :execrows
DELETE FROM key_material
WHERE account_id = sqlc.arg('account_id')
  AND key_epoch < sqlc.arg('key_epoch');

-- Every share of the account, locked for the rest of the caller's unit,
-- FOR NO KEY UPDATE as the row lock above, in key epoch order.
-- name: KeyMaterialListLockByAccountID :many
SELECT *
FROM key_material
WHERE account_id = sqlc.arg('account_id')
ORDER BY key_epoch
FOR NO KEY UPDATE;
