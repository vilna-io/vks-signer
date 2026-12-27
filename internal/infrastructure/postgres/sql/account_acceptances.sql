-- The node's acceptance of each account at its mark, one row per account.

-- name: AccountAcceptanceFind :one
SELECT *
FROM account_acceptances
WHERE account_id = sqlc.arg('account_id');

-- name: AccountAcceptanceGetLock :one
SELECT *
FROM account_acceptances
WHERE account_id = sqlc.arg('account_id')
FOR UPDATE;

-- Stores the acceptance, or raises the stored one to it: a row moves only to
-- a greater key epoch and never to another vault, so a second write at the
-- mark or below it, or under another vault, changes nothing. As for
-- BackupAccountUpsert in backup.sql, nothing is stored for a joining vault
-- or a vault with no row (VaultDeleteUndecidedJoining in vaults.sql).
-- name: AccountAcceptanceRaise :execrows
INSERT INTO account_acceptances (
    account_id,
    vault_id,
    key_epoch,
    certificate_hash,
    acceptance_bytes,
    acceptance_hash,
    accepted_at
)
SELECT sqlc.arg('account_id'),
       v.vault_id,
       sqlc.arg('key_epoch'),
       sqlc.arg('certificate_hash'),
       sqlc.arg('acceptance_bytes'),
       sqlc.arg('acceptance_hash'),
       sqlc.arg('accepted_at')
FROM vaults AS v
WHERE v.vault_id = sqlc.arg('vault_id')
  AND v.state <> 'joining'
ON CONFLICT (account_id) DO UPDATE
SET key_epoch = EXCLUDED.key_epoch,
    certificate_hash = EXCLUDED.certificate_hash,
    acceptance_bytes = EXCLUDED.acceptance_bytes,
    acceptance_hash = EXCLUDED.acceptance_hash,
    accepted_at = EXCLUDED.accepted_at
WHERE account_acceptances.key_epoch < EXCLUDED.key_epoch
  AND account_acceptances.vault_id = EXCLUDED.vault_id;

-- A take counts one new acceptance of the account above key epoch zero and
-- returns the count; no row means the count is at its cap. The unit that
-- takes it stores that acceptance, under the vault row lock. A count whose
-- end has passed counts as absent: it starts again at one with expires_at,
-- the count's own end, thirty days from this take. A count that goes on
-- keeps its end.
-- name: AccountAcceptanceCountTake :one
INSERT INTO account_acceptance_counts (account_id, accepted, expires_at, updated_at)
VALUES (sqlc.arg('account_id'), 1, sqlc.arg('expires_at'), sqlc.arg('now'))
ON CONFLICT (account_id) DO UPDATE
SET accepted = CASE WHEN account_acceptance_counts.expires_at <= sqlc.arg('now') THEN 1
                    ELSE account_acceptance_counts.accepted + 1 END,
    expires_at = CASE WHEN account_acceptance_counts.expires_at <= sqlc.arg('now') THEN sqlc.arg('expires_at')
                      ELSE account_acceptance_counts.expires_at END,
    updated_at = sqlc.arg('now')
WHERE account_acceptance_counts.expires_at <= sqlc.arg('now')
   OR account_acceptance_counts.accepted < sqlc.arg('cap')::integer
RETURNING accepted;

-- The acceptances counted for the account; a count whose end has passed
-- counts none, as a take treats it.
-- name: AccountAcceptanceCountAccepted :one
SELECT COALESCE((
    SELECT accepted
    FROM account_acceptance_counts
    WHERE account_id = sqlc.arg('account_id')
      AND expires_at > sqlc.arg('now')
), 0)::integer AS accepted;
