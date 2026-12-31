-- The certificates of the node's accounts, one row per account and key
-- epoch. Both inserts refuse a joining vault (VaultDeleteUndecidedJoining in
-- vaults.sql).

-- name: AccountCertificateFind :one
SELECT *
FROM account_certificates
WHERE account_id = sqlc.arg('account_id')
  AND key_epoch = sqlc.arg('key_epoch');

-- name: AccountCertificateFindByHash :one
SELECT *
FROM account_certificates
WHERE certificate_hash = sqlc.arg('certificate_hash');

-- The floor: the greatest key epoch the node signed an acceptance of; no row
-- when it signed none. Read backwards through the primary key.
-- name: AccountCertificateGreatestAccepted :one
SELECT key_epoch
FROM account_certificates
WHERE account_id = sqlc.arg('account_id')
  AND acceptance_bytes IS NOT NULL
ORDER BY key_epoch DESC
LIMIT 1;

-- The final certificate of the account at its greatest key epoch.
-- name: AccountCertificateLatestFinal :one
SELECT *
FROM account_certificates
WHERE account_id = sqlc.arg('account_id')
  AND certificate_file IS NOT NULL
ORDER BY key_epoch DESC
LIMIT 1;

-- Stores the node's acceptance as a new row. A row of the account and key
-- epoch, or of the certificate hash, already there is left as it is.
-- name: AccountCertificatePutAcceptance :execrows
INSERT INTO account_certificates (
    account_id,
    key_epoch,
    vault_id,
    vault_hash,
    certificate_hash,
    acceptance_bytes,
    acceptance_hash,
    accepted_at
)
SELECT sqlc.arg('account_id'),
       sqlc.arg('key_epoch'),
       v.vault_id,
       sqlc.arg('vault_hash'),
       sqlc.arg('certificate_hash'),
       sqlc.arg('acceptance_bytes'),
       sqlc.arg('acceptance_hash'),
       sqlc.arg('accepted_at')
FROM vaults AS v
WHERE v.vault_id = sqlc.arg('vault_id')
  AND v.state <> 'joining'
ON CONFLICT DO NOTHING;

-- Stores a final certificate: a new row, or the file and the stored
-- statement on the row of the same certificate that holds no file yet. A
-- row of another certificate, or one that holds a file, is left as it is.
-- name: AccountCertificatePutFinal :execrows
INSERT INTO account_certificates (
    account_id,
    key_epoch,
    vault_id,
    vault_hash,
    certificate_hash,
    certificate_file,
    stored_canonical,
    stored_signature,
    stored_at
)
SELECT sqlc.arg('account_id'),
       sqlc.arg('key_epoch'),
       v.vault_id,
       sqlc.arg('vault_hash'),
       sqlc.arg('certificate_hash'),
       sqlc.arg('certificate_file'),
       sqlc.narg('stored_canonical'),
       sqlc.narg('stored_signature'),
       sqlc.arg('stored_at')
FROM vaults AS v
WHERE v.vault_id = sqlc.arg('vault_id')
  AND v.state <> 'joining'
ON CONFLICT (account_id, key_epoch) DO UPDATE
SET certificate_file = EXCLUDED.certificate_file,
    stored_canonical = EXCLUDED.stored_canonical,
    stored_signature = EXCLUDED.stored_signature,
    stored_at = EXCLUDED.stored_at
WHERE account_certificates.certificate_file IS NULL
  AND account_certificates.certificate_hash = EXCLUDED.certificate_hash
  AND account_certificates.vault_id = EXCLUDED.vault_id
  AND account_certificates.vault_hash = EXCLUDED.vault_hash;
