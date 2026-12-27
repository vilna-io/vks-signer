-- name: AuditEventInsert :one
INSERT INTO audit_events (
    actor_kind,
    actor_user_id,
    actor_login_snapshot,
    event_id,
    signer_id,
    vault_id,
    account_id,
    sequence,
    previous_event_hash,
    event_type,
    event_payload_hash,
    canonical_bytes,
    canonical_hash,
    identity_signature,
    created_at,
    updated_at
) VALUES (
    sqlc.arg('actor_kind'),
    sqlc.narg('actor_user_id'),
    sqlc.narg('actor_login_snapshot'),
    sqlc.arg('event_id'),
    sqlc.arg('signer_id'),
    sqlc.narg('vault_id'),
    sqlc.narg('account_id'),
    sqlc.arg('sequence'),
    sqlc.narg('previous_event_hash'),
    sqlc.arg('event_type'),
    sqlc.arg('event_payload_hash'),
    sqlc.arg('canonical_bytes'),
    sqlc.arg('canonical_hash'),
    sqlc.arg('identity_signature'),
    sqlc.arg('created_at'),
    sqlc.arg('updated_at')
)
RETURNING *;

-- name: AuditChainLock :exec
SELECT pg_advisory_xact_lock(sqlc.arg('lock_key')::bigint);

-- name: AuditEventFindLatestBySignerID :one
SELECT *
FROM audit_events
WHERE signer_id = sqlc.arg('signer_id')
ORDER BY sequence DESC
LIMIT 1;

-- name: AuditEventFindLatestByAccountID :one
SELECT *
FROM audit_events
WHERE account_id = sqlc.arg('account_id')
ORDER BY sequence DESC
LIMIT 1;

-- name: AuditEventSelectAll :many
SELECT *
FROM audit_events
ORDER BY
    CASE WHEN sqlc.arg('order_by')::text = 'created_at' AND NOT sqlc.arg('order_desc')::boolean
        THEN created_at END ASC,
    CASE WHEN sqlc.arg('order_by')::text = 'created_at' AND sqlc.arg('order_desc')::boolean
        THEN created_at END DESC,
    CASE WHEN sqlc.arg('order_by')::text = 'sequence' AND NOT sqlc.arg('order_desc')::boolean
        THEN sequence END ASC,
    CASE WHEN sqlc.arg('order_by')::text = 'sequence' AND sqlc.arg('order_desc')::boolean
        THEN sequence END DESC,
    CASE WHEN NOT sqlc.arg('order_desc')::boolean THEN event_id END ASC,
    CASE WHEN sqlc.arg('order_desc')::boolean THEN event_id END DESC
LIMIT sqlc.arg('page_limit')::bigint OFFSET sqlc.arg('page_offset')::bigint;

-- name: AuditEventCount :one
SELECT count(*)
FROM audit_events;

-- The first event of one of the once-per-fact types with the payload hash.
-- The type list is the predicate of audit_events_once_fact_idx,
-- spelled out so that every plan of the statement can use the index. The
-- repository refuses a type outside it before the statement runs.
-- name: AuditEventFindByTypeAndPayload :one
SELECT *
FROM audit_events
WHERE event_type = sqlc.arg('event_type')
  AND event_payload_hash = sqlc.arg('event_payload_hash')
  AND event_type IN ('restore_part_issued', 'share_restored', 'account_refused_max_accounts', 'transfer_key_attested',
                     'transfer_certificate_accepted', 'account_switched')
ORDER BY sequence
LIMIT 1;
