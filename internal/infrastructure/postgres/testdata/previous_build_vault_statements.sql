-- The statements the previous release runs on vaults, copied verbatim from the
-- code sqlc generated for it, with the column lists it expanded. Its worker
-- runs VaultInsert and VaultExpireSweep, its API runs VaultUpdateDecision.
-- Keep the text as it is: it stands for a build that is already deployed.

-- name: VaultInsert :one
INSERT INTO vaults (
    vault_id,
    vault_hash,
    state,
    manifest_canonical,
    received_at,
    expires_at,
    created_at,
    updated_at
) VALUES (
    $1,
    $2,
    $3,
    $4,
    $5,
    $6,
    $7,
    $8
)
ON CONFLICT DO NOTHING
RETURNING vault_id, vault_hash, state, manifest_canonical, decision, decision_source, decision_artifact_bytes, decision_artifact_hash, received_at, expires_at, decided_at, created_at, updated_at

-- name: VaultUpdateDecision :execrows
UPDATE vaults
SET state = $1,
    decision = $2,
    decision_source = $3,
    decision_artifact_bytes = $4,
    decision_artifact_hash = $5,
    decided_at = $6,
    updated_at = $7
WHERE vault_id = $8

-- name: VaultExpireSweep :execrows
UPDATE vaults
SET state = 'expired',
    updated_at = $1
WHERE vault_id IN (
    SELECT due.vault_id
    FROM vaults AS due
    WHERE due.state = 'invited'
      AND due.expires_at <= $1
    ORDER BY due.expires_at, due.vault_id
    LIMIT $2::bigint
    FOR UPDATE SKIP LOCKED
)
