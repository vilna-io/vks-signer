-- name: AccountCertificateInsert :one
INSERT INTO account_certificates (
    account_id,
    key_epoch,
    certificate_bytes,
    certificate_hash,
    acceptance_bytes,
    acceptance_hash,
    created_at,
    updated_at
) VALUES (
    sqlc.arg('account_id'),
    sqlc.arg('key_epoch'),
    sqlc.arg('certificate_bytes'),
    sqlc.arg('certificate_hash'),
    sqlc.arg('acceptance_bytes'),
    sqlc.arg('acceptance_hash'),
    sqlc.arg('created_at'),
    sqlc.arg('updated_at')
)
ON CONFLICT DO NOTHING
RETURNING *;

-- name: AccountCertificateFindByAccountIDAndKeyEpoch :one
SELECT *
FROM account_certificates
WHERE account_id = sqlc.arg('account_id')
  AND key_epoch = sqlc.arg('key_epoch');

-- The key epochs of the node's own certificates of one account, in order.
-- name: AccountCertificateSelectKeyEpochs :many
SELECT key_epoch
FROM account_certificates
WHERE account_id = sqlc.arg('account_id')
ORDER BY key_epoch;
