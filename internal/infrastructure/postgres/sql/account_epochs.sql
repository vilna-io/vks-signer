-- name: AccountEpochInsert :one
INSERT INTO account_epochs (
    account_id,
    key_epoch,
    state,
    created_at,
    updated_at
) VALUES (
    sqlc.arg('account_id'),
    sqlc.arg('key_epoch'),
    sqlc.arg('state'),
    sqlc.arg('created_at'),
    sqlc.arg('updated_at')
)
ON CONFLICT DO NOTHING
RETURNING *;

-- name: AccountEpochFindByAccountIDAndKeyEpoch :one
SELECT *
FROM account_epochs
WHERE account_id = sqlc.arg('account_id')
  AND key_epoch = sqlc.arg('key_epoch');

-- FOR NO KEY UPDATE, as the account row lock (accounts.sql): no update of
-- the row changes its key, and the insert of a row that references the epoch
-- (a transaction the announcement store receives, a signing attempt) takes a
-- FOR KEY SHARE this mode leaves free.
-- name: AccountEpochGetLockByAccountIDAndKeyEpoch :one
SELECT *
FROM account_epochs
WHERE account_id = sqlc.arg('account_id')
  AND key_epoch = sqlc.arg('key_epoch')
FOR NO KEY UPDATE;

-- name: AccountEpochUpdateState :execrows
UPDATE account_epochs
SET state = sqlc.arg('state'),
    failure_code = sqlc.narg('failure_code'),
    failure_detail = sqlc.narg('failure_detail'),
    updated_at = sqlc.arg('updated_at')
WHERE account_id = sqlc.arg('account_id')
  AND key_epoch = sqlc.arg('key_epoch');

-- name: AccountEpochListByAccountID :many
SELECT *
FROM account_epochs
WHERE account_id = sqlc.arg('account_id')
ORDER BY key_epoch;

-- name: AccountEpochClose :execrows
UPDATE account_epochs
SET state = 'failed',
    failure_code = sqlc.arg('failure_code'),
    failure_detail = NULL,
    updated_at = sqlc.arg('updated_at')
WHERE account_id = sqlc.arg('account_id')
  AND state IN ('preparing', 'material_pending', 'attested', 'self_tested');
