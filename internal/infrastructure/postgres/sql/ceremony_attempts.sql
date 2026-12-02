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
