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

-- The epoch row a change of access runs at, preparing: inserted, or an
-- existing row of the key epoch set back to preparing for a new run of it.
-- An active or retired epoch is never set back, and then no row is returned.
-- name: AccountEpochPrepare :one
INSERT INTO account_epochs (
    account_id,
    key_epoch,
    state,
    created_at,
    updated_at
) VALUES (
    sqlc.arg('account_id'),
    sqlc.arg('key_epoch'),
    'preparing',
    sqlc.arg('now'),
    sqlc.arg('now')
)
ON CONFLICT (account_id, key_epoch) DO UPDATE
SET state = 'preparing',
    failure_code = NULL,
    failure_detail = NULL,
    updated_at = sqlc.arg('now')
WHERE account_epochs.state NOT IN ('active', 'retired')
RETURNING key_epoch;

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

-- The switch of an account to a later key epoch retires every epoch below
-- it that has not ended: the active one it leaves, and the ones of runs the
-- account never switched to, which no share stands over once the switch
-- erased the shares below. A failed or quarantined epoch keeps its end and
-- its failure code. Epochs at and above the key epoch are left alone.
-- name: AccountEpochRetireBelow :execrows
UPDATE account_epochs
SET state = 'retired',
    updated_at = sqlc.arg('updated_at')
WHERE account_id = sqlc.arg('account_id')
  AND key_epoch < sqlc.arg('key_epoch')
  AND state IN ('preparing', 'material_pending', 'attested', 'self_tested', 'active');
