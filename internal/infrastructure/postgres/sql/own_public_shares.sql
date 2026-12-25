-- The node's own public share of an account at a key epoch, cached once.

-- The first value stored for an account and key epoch stays; a second
-- insert at the key stores nothing.
-- name: OwnPublicShareInsert :execrows
INSERT INTO own_public_shares (
    account_id,
    key_epoch,
    own_public_share,
    read_at
) VALUES (
    sqlc.arg('account_id'),
    sqlc.arg('key_epoch'),
    sqlc.arg('own_public_share'),
    sqlc.arg('read_at')
)
ON CONFLICT (account_id, key_epoch) DO NOTHING;

-- name: OwnPublicShareFind :one
SELECT *
FROM own_public_shares
WHERE account_id = sqlc.arg('account_id')
  AND key_epoch = sqlc.arg('key_epoch');
