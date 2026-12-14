-- name: VaultInsert :one
INSERT INTO vaults (
    vault_id,
    vault_hash,
    state,
    manifest_canonical,
    received_at,
    expires_at,
    created_at,
    updated_at
) VALUES (
    sqlc.arg('vault_id'),
    sqlc.arg('vault_hash'),
    sqlc.arg('state'),
    sqlc.arg('manifest_canonical'),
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

-- name: VaultGetLockByVaultID :one
SELECT *
FROM vaults
WHERE vault_id = sqlc.arg('vault_id')
FOR UPDATE;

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

-- name: VaultSelectAll :many
SELECT *
FROM vaults
WHERE coalesce(cardinality(sqlc.arg('states')::text[]), 0) = 0 OR state = ANY(sqlc.arg('states')::text[])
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
WHERE coalesce(cardinality(sqlc.arg('states')::text[]), 0) = 0 OR state = ANY(sqlc.arg('states')::text[]);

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
