-- The transfer tries the node admitted, one per account and key epoch, with
-- their attestations, and its answers to requests for one seat of a try.

-- name: TransferTryFind :one
SELECT *
FROM transfer_tries
WHERE account_id = sqlc.arg('account_id')
  AND key_epoch = sqlc.arg('key_epoch');

-- name: TransferTryGetLock :one
SELECT *
FROM transfer_tries
WHERE account_id = sqlc.arg('account_id')
  AND key_epoch = sqlc.arg('key_epoch')
FOR UPDATE;

-- name: TransferTryFindByAttempt :one
SELECT *
FROM transfer_tries
WHERE attempt_id = sqlc.arg('attempt_id');

-- name: TransferTryExistsForAccount :one
SELECT EXISTS (
    SELECT 1
    FROM transfer_tries
    WHERE account_id = sqlc.arg('account_id')
) AS found;

-- A try is stored once per account and key epoch; a second insert at the key
-- stores nothing and leaves the stored try as it is. The conflict target is
-- named so that an attempt id stored for another account or epoch is not
-- swallowed: it fails on transfer_tries_attempt_id_key.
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

-- Deleting a try takes its answers with it.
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

-- A try's restore attestation is written once, only on a try of role new
-- admitted under the attempt, and only while it has none.
-- name: TransferTryAttest :execrows
UPDATE transfer_tries
SET attestation_canonical = sqlc.arg('attestation_canonical'),
    attestation_signature = sqlc.arg('attestation_signature'),
    attested_at = sqlc.arg('attested_at')
WHERE account_id = sqlc.arg('account_id')
  AND key_epoch = sqlc.arg('key_epoch')
  AND attempt_id = sqlc.arg('attempt_id')
  AND role = 'new'
  AND attestation_canonical IS NULL;

-- A try's key attestation is written once, only under the attempt the try
-- was admitted with, and only while it has none. The table's shape check
-- refuses one on a try of role new that holds no restore attestation.
-- name: TransferTryAttestKey :execrows
UPDATE transfer_tries
SET key_attestation_canonical = sqlc.arg('key_attestation_canonical'),
    key_attestation_signature = sqlc.arg('key_attestation_signature'),
    key_attested_at = sqlc.arg('key_attested_at')
WHERE account_id = sqlc.arg('account_id')
  AND key_epoch = sqlc.arg('key_epoch')
  AND attempt_id = sqlc.arg('attempt_id')
  AND key_attestation_canonical IS NULL;

-- Clearing a try's restore attestation clears its key attestation with it,
-- so neither outlives the share they were signed for.
-- name: TransferTryClearAttestation :exec
UPDATE transfer_tries
SET attestation_canonical = NULL,
    attestation_signature = NULL,
    attested_at = NULL,
    key_attestation_canonical = NULL,
    key_attestation_signature = NULL,
    key_attested_at = NULL
WHERE account_id = sqlc.arg('account_id')
  AND key_epoch = sqlc.arg('key_epoch');

-- One answer per try and seat; a second insert for the seat stores nothing
-- and leaves the stored answer as it is. An answer names its try's attempt,
-- so one for a try that was replaced or deleted fails on
-- transfer_answers_try_fkey.
-- name: TransferAnswerInsert :execrows
INSERT INTO transfer_answers (
    account_id,
    key_epoch,
    attempt_id,
    seat,
    backup_hash,
    refusal,
    part_canonical,
    part_signature,
    stored_at
) VALUES (
    sqlc.arg('account_id'),
    sqlc.arg('key_epoch'),
    sqlc.arg('attempt_id'),
    sqlc.arg('seat'),
    sqlc.arg('backup_hash'),
    sqlc.narg('refusal'),
    sqlc.arg('part_canonical'),
    sqlc.arg('part_signature'),
    sqlc.arg('stored_at')
)
ON CONFLICT DO NOTHING;

-- name: TransferAnswerFind :one
SELECT *
FROM transfer_answers
WHERE account_id = sqlc.arg('account_id')
  AND key_epoch = sqlc.arg('key_epoch')
  AND seat = sqlc.arg('seat');
