-- The seat shares the node holds as a seat's new holder, one per account,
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

-- The switch seals the share an acceptance attests again as the account's
-- key material and then deletes it, by the sealed hash the reseal was made
-- from. It is the one statement that deletes a detached share: a share
-- attached to its try, or one under another sealed hash, is left as it is.
-- name: RestoredShareConsume :execrows
DELETE FROM restored_shares
WHERE account_id = sqlc.arg('account_id')
  AND attempt_id IS NULL
  AND sealed_hash = sqlc.arg('sealed_hash');
