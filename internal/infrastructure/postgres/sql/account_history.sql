-- The final certificates of an account the node verified on its own chain,
-- whether or not it holds the account.

-- A certificate is stored once per account and key epoch; a second insert at
-- the key is the answer that the epoch has its row already, which stays as it
-- was stored.
-- name: AccountHistoryInsert :execrows
INSERT INTO account_history (
    account_id,
    key_epoch,
    vault_id,
    vault_hash,
    certificate_hash,
    certificate_file,
    stored_at
) VALUES (
    sqlc.arg('account_id'),
    sqlc.arg('key_epoch'),
    sqlc.arg('vault_id'),
    sqlc.arg('vault_hash'),
    sqlc.arg('certificate_hash'),
    sqlc.arg('certificate_file'),
    sqlc.arg('stored_at')
)
ON CONFLICT (account_id, key_epoch) DO NOTHING;

-- The history row of an account with the greatest key epoch.
-- name: AccountHistoryFindGreatest :one
SELECT *
FROM account_history
WHERE account_id = sqlc.arg('account_id')
ORDER BY key_epoch DESC
LIMIT 1;

-- The key epoch, version and certificate hash of each history row of an
-- account, by key epoch, served by the account prefix of
-- account_history_pkey.
-- name: AccountHistorySelectStates :many
SELECT key_epoch, vault_id, vault_hash, certificate_hash
FROM account_history
WHERE account_id = sqlc.arg('account_id')
ORDER BY key_epoch;

-- The history row of an account with the certificate hash, served by the
-- unique certificate hash.
-- name: AccountHistoryFindByCertificateHash :one
SELECT *
FROM account_history
WHERE certificate_hash = sqlc.arg('certificate_hash')
  AND account_id = sqlc.arg('account_id');
