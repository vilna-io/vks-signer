-- The worker's record of the paired Hub's support for this build: one row,
-- keyed by the pairing's hub_id. The worker writes it; the API reads it.

-- name: HubSupportRecordAnswer :exec
-- Creates the row on the first answer and replaces the announcement and every
-- answer column afterwards. The caller passes NULL for the columns the other
-- kind of answer carries, so the row says exactly what the last answer said.
-- The policy columns are not named: a fresh row has no policy, and an answer
-- leaves a stored one as it was.
INSERT INTO hub_support (
    hub_id,
    announced_release,
    announced_capabilities,
    hub_release,
    state,
    latest_release,
    minimum_release,
    supported_until_unix_ms,
    update_required,
    reason,
    detail,
    observed_at_unix_ms
) VALUES (
    sqlc.arg('hub_id'),
    sqlc.arg('announced_release'),
    sqlc.arg('announced_capabilities')::text[],
    sqlc.narg('hub_release'),
    sqlc.arg('state'),
    sqlc.narg('latest_release'),
    sqlc.narg('minimum_release'),
    sqlc.narg('supported_until_unix_ms'),
    sqlc.narg('update_required'),
    sqlc.arg('reason'),
    sqlc.arg('detail'),
    sqlc.arg('observed_at_unix_ms')
)
ON CONFLICT (hub_id) DO UPDATE SET
    announced_release = EXCLUDED.announced_release,
    announced_capabilities = EXCLUDED.announced_capabilities,
    hub_release = EXCLUDED.hub_release,
    state = EXCLUDED.state,
    latest_release = EXCLUDED.latest_release,
    minimum_release = EXCLUDED.minimum_release,
    supported_until_unix_ms = EXCLUDED.supported_until_unix_ms,
    update_required = EXCLUDED.update_required,
    reason = EXCLUDED.reason,
    detail = EXCLUDED.detail,
    observed_at_unix_ms = EXCLUDED.observed_at_unix_ms;

-- name: HubSupportRecordPolicy :execrows
-- Stores a verified policy only when none is stored or the new one was issued
-- strictly later. The comparison and the write are one statement: under READ
-- COMMITTED an UPDATE re-evaluates its WHERE against the row it locked, so two
-- concurrent writers cannot leave the older policy behind. Zero rows means
-- nothing was written: the stored policy is as new or newer, or no answer has
-- created the row yet.
UPDATE hub_support
SET policy_bytes = sqlc.arg('policy_bytes'),
    policy_signature = sqlc.arg('policy_signature'),
    policy_issued_at_unix_ms = sqlc.arg('policy_issued_at_unix_ms')
WHERE hub_id = sqlc.arg('hub_id')
  AND (policy_issued_at_unix_ms IS NULL OR policy_issued_at_unix_ms < sqlc.arg('policy_issued_at_unix_ms'));

-- name: HubSupportFind :one
SELECT *
FROM hub_support;
