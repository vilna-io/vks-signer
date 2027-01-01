-- name: CeremonyAttemptInsert :one
INSERT INTO ceremony_attempts (
    attempt_id,
    account_id,
    key_epoch,
    kind,
    state,
    request_bytes,
    request_hash,
    expires_at,
    created_at,
    updated_at
) VALUES (
    sqlc.arg('attempt_id'),
    sqlc.arg('account_id'),
    sqlc.arg('key_epoch'),
    sqlc.arg('kind'),
    sqlc.arg('state'),
    sqlc.arg('request_bytes'),
    sqlc.arg('request_hash'),
    sqlc.arg('expires_at'),
    sqlc.arg('created_at'),
    sqlc.arg('updated_at')
)
ON CONFLICT DO NOTHING
RETURNING *;

-- name: CeremonyAttemptFindByAttemptID :one
SELECT *
FROM ceremony_attempts
WHERE attempt_id = sqlc.arg('attempt_id');

-- name: CeremonyAttemptGetLockByAttemptID :one
SELECT *
FROM ceremony_attempts
WHERE attempt_id = sqlc.arg('attempt_id')
FOR UPDATE;

-- Ends the live change-of-access run of the account, if any, because a new
-- run is admitted in its place: failed as replaced, in the form the restart
-- sweep ends a run in (native_state.sql), since a failed run has started.
-- At most one is live (ceremony_attempts_one_live_change_per_account_key).
-- name: CeremonyAttemptEndLiveChange :one
UPDATE ceremony_attempts
SET state = 'failed',
    error_code = 'replaced',
    error_detail = 'a new change of access run of the account was admitted in its place',
    started_at = COALESCE(started_at, sqlc.arg('ended_at')),
    ended_at = sqlc.arg('ended_at'),
    updated_at = sqlc.arg('ended_at')
WHERE account_id = sqlc.arg('account_id')
  AND kind = 'change'
  AND state IN ('pending', 'running')
RETURNING attempt_id;

-- The live change-of-access run of the account, if any, locked for the rest
-- of the caller's unit: the switch of the account ends it. At most one is
-- live (ceremony_attempts_one_live_change_per_account_key).
-- name: CeremonyAttemptGetLockLiveChangeByAccountID :one
SELECT *
FROM ceremony_attempts
WHERE account_id = sqlc.arg('account_id')
  AND kind = 'change'
  AND state IN ('pending', 'running')
FOR UPDATE;

-- name: CeremonyAttemptUpdateOutcome :execrows
UPDATE ceremony_attempts
SET state = sqlc.arg('state'),
    response_bytes = sqlc.narg('response_bytes'),
    response_hash = sqlc.narg('response_hash'),
    error_code = sqlc.narg('error_code'),
    error_detail = sqlc.narg('error_detail'),
    started_at = sqlc.narg('started_at'),
    ended_at = sqlc.narg('ended_at'),
    updated_at = sqlc.arg('updated_at')
WHERE attempt_id = sqlc.arg('attempt_id');

-- name: CeremonyAttemptSelectOthersForKind :many
SELECT *
FROM ceremony_attempts
WHERE account_id = sqlc.arg('account_id')
  AND key_epoch = sqlc.arg('key_epoch')
  AND kind = sqlc.arg('kind')
  AND attempt_id <> sqlc.arg('attempt_id')
ORDER BY created_at, attempt_id;
