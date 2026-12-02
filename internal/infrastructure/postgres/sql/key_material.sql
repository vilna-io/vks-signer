-- name: KeyMaterialInsert :one
INSERT INTO key_material (
    account_id,
    key_epoch,
    state,
    sealed_bytes,
    sealed_hash,
    public_key,
    suite,
    backend_version,
    created_at,
    updated_at
) VALUES (
    sqlc.arg('account_id'),
    sqlc.arg('key_epoch'),
    sqlc.arg('state'),
    sqlc.arg('sealed_bytes'),
    sqlc.arg('sealed_hash'),
    sqlc.arg('public_key'),
    sqlc.arg('suite'),
    sqlc.arg('backend_version'),
    sqlc.arg('created_at'),
    sqlc.arg('updated_at')
)
ON CONFLICT DO NOTHING
RETURNING *;

-- name: KeyMaterialFindByAccountIDAndKeyEpoch :one
SELECT *
FROM key_material
WHERE account_id = sqlc.arg('account_id')
  AND key_epoch = sqlc.arg('key_epoch');

-- name: KeyMaterialAbandonByAccount :execrows
UPDATE key_material
SET state = 'abandoned',
    updated_at = sqlc.arg('updated_at')
WHERE account_id = sqlc.arg('account_id')
  AND state = 'pending';

-- name: KeyMaterialGetLockByAccountIDAndKeyEpoch :one
SELECT *
FROM key_material
WHERE account_id = sqlc.arg('account_id')
  AND key_epoch = sqlc.arg('key_epoch')
FOR UPDATE;

-- name: KeyMaterialUpdateState :execrows
UPDATE key_material
SET state = sqlc.arg('state'),
    updated_at = sqlc.arg('updated_at')
WHERE account_id = sqlc.arg('account_id')
  AND key_epoch = sqlc.arg('key_epoch');
