-- name: HubPairingInsert :one
INSERT INTO hub_pairing (
    singleton,
    hub_id,
    identity_public_key,
    identity_fingerprint,
    endpoint,
    session_generation,
    paired_at,
    created_at,
    updated_at
) VALUES (
    true,
    sqlc.arg('hub_id'),
    sqlc.arg('identity_public_key'),
    sqlc.arg('identity_fingerprint'),
    sqlc.arg('endpoint'),
    sqlc.arg('session_generation'),
    sqlc.arg('paired_at'),
    sqlc.arg('created_at'),
    sqlc.arg('updated_at')
)
RETURNING *;

-- name: HubPairingLock :exec
SELECT pg_advisory_xact_lock(sqlc.arg('lock_key')::bigint);

-- name: HubPairingFind :one
SELECT *
FROM hub_pairing
WHERE singleton = true;

-- name: HubPairingGetLock :one
SELECT *
FROM hub_pairing
WHERE singleton = true
FOR UPDATE;

-- name: HubPairingAdvanceSessionGeneration :one
UPDATE hub_pairing
SET session_generation = GREATEST(session_generation + 1, sqlc.arg('floor')::bigint),
    updated_at = sqlc.arg('updated_at')
WHERE singleton = true
RETURNING *;
