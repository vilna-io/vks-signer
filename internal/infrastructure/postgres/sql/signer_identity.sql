-- name: SignerIdentityInsert :one
INSERT INTO signer_identity (
    singleton,
    signer_id,
    party_name,
    identity_public_key,
    identity_fingerprint,
    encryption_public_key,
    encryption_fingerprint,
    sealed_identity_key,
    sealed_encryption_key,
    created_at,
    updated_at
) VALUES (
    true,
    sqlc.arg('signer_id'),
    sqlc.arg('party_name'),
    sqlc.arg('identity_public_key'),
    sqlc.arg('identity_fingerprint'),
    sqlc.arg('encryption_public_key'),
    sqlc.arg('encryption_fingerprint'),
    sqlc.arg('sealed_identity_key'),
    sqlc.arg('sealed_encryption_key'),
    sqlc.arg('created_at'),
    sqlc.arg('updated_at')
)
RETURNING *;

-- name: SignerIdentityFind :one
SELECT *
FROM signer_identity
WHERE singleton = true;
