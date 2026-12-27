-- The seat shares the node restored as a seat's new holder, one per account,
-- each with the try it belongs to or detached from every try.

-- The share the node holds of an account; one at most.
-- name: RestoredShareFind :one
SELECT *
FROM restored_shares
WHERE account_id = sqlc.arg('account_id');

-- name: RestoredShareGetLock :one
SELECT *
FROM restored_shares
WHERE account_id = sqlc.arg('account_id')
FOR UPDATE;

-- A share is detached from its try only from the try it belongs to; a share
-- detached already, or one of another try, is left as it is.
-- name: RestoredShareDetach :execrows
UPDATE restored_shares
SET attempt_id = NULL
WHERE account_id = sqlc.arg('account_id')
  AND attempt_id = sqlc.arg('attempt_id')::uuid;

-- A later restore of the account's one try replaces the share that try
-- holds: the unit deletes it before it stores the next. A share detached
-- from its try, which an acceptance attests, is never deleted here,
-- whatever the caller read before; only RestoredShareConsume deletes one.
-- name: RestoredShareDelete :execrows
DELETE FROM restored_shares
WHERE account_id = sqlc.arg('account_id')
  AND attempt_id IS NOT NULL;

-- The switch seals the share an acceptance attests again as the account's
-- key material and then deletes it, by the sealed hash the reseal was made
-- from. It is the one statement that deletes a detached share: a share
-- attached to its try, or one under another sealed hash, is left as it is.
-- name: RestoredShareConsume :execrows
DELETE FROM restored_shares
WHERE account_id = sqlc.arg('account_id')
  AND attempt_id IS NULL
  AND sealed_hash = sqlc.arg('sealed_hash');

-- A share names its try's attempt, so one for a try that was replaced or
-- deleted fails on restored_shares_try_fkey. The unit deleted the account's
-- previous share first, so a conflict on the account is a failure.
-- name: RestoredShareInsert :execrows
INSERT INTO restored_shares (
    account_id,
    key_epoch,
    attempt_id,
    seat,
    suite,
    backend_version,
    sealed_bytes,
    sealed_hash,
    own_public_share,
    stored_at
) VALUES (
    sqlc.arg('account_id'),
    sqlc.arg('key_epoch'),
    sqlc.arg('attempt_id'),
    sqlc.arg('seat'),
    sqlc.arg('suite'),
    sqlc.arg('backend_version'),
    sqlc.arg('sealed_bytes'),
    sqlc.arg('sealed_hash'),
    sqlc.arg('own_public_share'),
    sqlc.arg('stored_at')
);
