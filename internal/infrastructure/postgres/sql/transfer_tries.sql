-- The transfer tries the node admitted, one per account whatever its key
-- epoch, with their key attestations.

-- The account's try, served by transfer_tries_one_per_account_key.
-- name: TransferTryFindByAccount :one
SELECT *
FROM transfer_tries
WHERE account_id = sqlc.arg('account_id');

-- name: TransferTryGetLockByAccount :one
SELECT *
FROM transfer_tries
WHERE account_id = sqlc.arg('account_id')
FOR UPDATE;

-- name: TransferTryFindByAttempt :one
SELECT *
FROM transfer_tries
WHERE attempt_id = sqlc.arg('attempt_id');

-- A try is stored once per account; a second insert at the stored try's key
-- epoch stores nothing and leaves the stored try as it is. The conflict target
-- is named so that an attempt id stored for another account is not
-- swallowed: it fails on transfer_tries_attempt_id_key, and a try of the
-- account at another key epoch fails on transfer_tries_one_per_account_key.
-- name: TransferTryInsert :execrows
INSERT INTO transfer_tries (
    account_id,
    key_epoch,
    vault_id,
    attempt_id,
    manifest_canonical,
    manifest_hash,
    target_vault_hash,
    base_certificate_hash,
    base_key_epoch,
    role,
    own_seat,
    expires_at,
    admitted_at
) VALUES (
    sqlc.arg('account_id'),
    sqlc.arg('key_epoch'),
    sqlc.arg('vault_id'),
    sqlc.arg('attempt_id'),
    sqlc.arg('manifest_canonical'),
    sqlc.arg('manifest_hash'),
    sqlc.arg('target_vault_hash'),
    sqlc.arg('base_certificate_hash'),
    sqlc.arg('base_key_epoch'),
    sqlc.arg('role'),
    sqlc.arg('own_seat'),
    sqlc.arg('expires_at'),
    sqlc.arg('admitted_at')
)
ON CONFLICT (account_id, key_epoch) DO NOTHING;

-- name: TransferTryDelete :execrows
DELETE FROM transfer_tries
WHERE account_id = sqlc.arg('account_id')
  AND key_epoch = sqlc.arg('key_epoch');

-- An abort deletes the try only when the attempt, the account and the
-- manifest hash all name it.
-- name: TransferTryDeleteAborted :execrows
DELETE FROM transfer_tries
WHERE attempt_id = sqlc.arg('attempt_id')
  AND account_id = sqlc.arg('account_id')
  AND manifest_hash = sqlc.arg('manifest_hash');

-- One call deletes at most batch_limit tries whose manifest window ended,
-- the longest overdue first. Rows another transaction holds are left for the
-- next call, so a unit that holds a try never waits on the sweep.
-- name: TransferTryDeleteExpired :execrows
DELETE FROM transfer_tries
WHERE (account_id, key_epoch) IN (
    SELECT due.account_id, due.key_epoch
    FROM transfer_tries AS due
    WHERE due.expires_at <= sqlc.arg('now')
    ORDER BY due.expires_at, due.account_id, due.key_epoch
    LIMIT sqlc.arg('batch_limit')::bigint
    FOR UPDATE SKIP LOCKED
);

-- A try's key attestation is written once, only under the attempt the try
-- was admitted with, and only while it has none.
-- name: TransferTryAttestKey :execrows
UPDATE transfer_tries
SET key_attestation_canonical = sqlc.arg('key_attestation_canonical'),
    key_attestation_signature = sqlc.arg('key_attestation_signature'),
    key_attested_at = sqlc.arg('key_attested_at')
WHERE account_id = sqlc.arg('account_id')
  AND key_epoch = sqlc.arg('key_epoch')
  AND attempt_id = sqlc.arg('attempt_id')
  AND key_attestation_canonical IS NULL;
