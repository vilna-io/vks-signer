-- The backup rounds of the accounts this node takes part in backing up, their
-- recovery key sets, the copies the node holds and the pins of each seat's
-- own public share. Rounds of an account are ordered by round_id.

-- name: BackupAccountFind :one
SELECT *
FROM backup_accounts
WHERE account_id = sqlc.arg('account_id');

-- One row per account. The vault an account belongs to never changes: a row
-- of another vault is left as it is and the statement reports no row.
-- name: BackupAccountUpsert :execrows
INSERT INTO backup_accounts (
    account_id,
    vault_id,
    greatest_round_id,
    confirmed_round_id,
    confirmed_target,
    updated_at
) VALUES (
    sqlc.arg('account_id'),
    sqlc.arg('vault_id'),
    sqlc.arg('greatest_round_id'),
    sqlc.narg('confirmed_round_id'),
    sqlc.narg('confirmed_target'),
    now()
)
ON CONFLICT (account_id) DO UPDATE
SET greatest_round_id = EXCLUDED.greatest_round_id,
    confirmed_round_id = EXCLUDED.confirmed_round_id,
    confirmed_target = EXCLUDED.confirmed_target,
    updated_at = EXCLUDED.updated_at
WHERE backup_accounts.vault_id = EXCLUDED.vault_id;

-- name: BackupRoundFind :one
SELECT *
FROM backup_rounds
WHERE account_id = sqlc.arg('account_id')
  AND round_id = sqlc.arg('round_id');

-- A round is stored when the node starts taking part in it; its later states
-- are reached only by the statements that move it.
-- name: BackupRoundInsert :exec
INSERT INTO backup_rounds (
    account_id,
    round_id,
    vault_id,
    vault_hash,
    key_set_hash,
    certificate_hash,
    certificate_file,
    state,
    own_copy_canonical,
    own_copy_signature,
    started_at
) VALUES (
    sqlc.arg('account_id'),
    sqlc.arg('round_id'),
    sqlc.arg('vault_id'),
    sqlc.arg('vault_hash'),
    sqlc.arg('key_set_hash'),
    sqlc.arg('certificate_hash'),
    sqlc.arg('certificate_file'),
    'started',
    sqlc.arg('own_copy_canonical'),
    sqlc.arg('own_copy_signature'),
    sqlc.arg('started_at')
);

-- name: BackupRoundKeyInsert :exec
INSERT INTO backup_round_keys (
    account_id,
    round_id,
    seat,
    signer_id,
    issue,
    public_key
) VALUES (
    sqlc.arg('account_id'),
    sqlc.arg('round_id'),
    sqlc.arg('seat'),
    sqlc.arg('signer_id'),
    sqlc.arg('issue'),
    sqlc.arg('public_key')
);

-- The key set of one round, in the order of the seats' bytes.
-- name: BackupRoundKeySelect :many
SELECT *
FROM backup_round_keys
WHERE account_id = sqlc.arg('account_id')
  AND round_id = sqlc.arg('round_id')
ORDER BY seat COLLATE "C";

-- The account's started round goes, with its key set; it holds no copy.
-- name: BackupRoundDeleteStarted :execrows
DELETE FROM backup_rounds
WHERE account_id = sqlc.arg('account_id')
  AND state = 'started';

-- name: BackupRoundCountUnconfirmed :one
SELECT count(*)
FROM backup_rounds
WHERE account_id = sqlc.arg('account_id')
  AND state = 'attested'
  AND vault_hash = sqlc.arg('vault_hash')
  AND round_id > sqlc.arg('after');

-- A round moves from started to attested once and from nowhere else.
-- name: BackupRoundAttest :execrows
UPDATE backup_rounds
SET state = 'attested',
    attestation_canonical = sqlc.arg('attestation_canonical'),
    attestation_signature = sqlc.arg('attestation_signature'),
    attested_at = sqlc.arg('attested_at')
WHERE account_id = sqlc.arg('account_id')
  AND round_id = sqlc.arg('round_id')
  AND state = 'started';

-- A round moves from attested to confirmed once and from nowhere else.
-- name: BackupRoundConfirm :execrows
UPDATE backup_rounds
SET state = 'confirmed',
    result_canonical = sqlc.arg('result_canonical'),
    confirmed_at = sqlc.arg('confirmed_at')
WHERE account_id = sqlc.arg('account_id')
  AND round_id = sqlc.arg('round_id')
  AND state = 'attested';

-- The rounds of an account that hold no copy go, except the started one, the
-- one kept and the newest the node confirmed.
-- name: BackupRoundDeleteEmpty :execrows
DELETE FROM backup_rounds AS r
WHERE r.account_id = sqlc.arg('account_id')
  AND r.state <> 'started'
  AND r.round_id <> sqlc.arg('keep')
  AND NOT EXISTS (
      SELECT 1 FROM backup_accounts AS a
      WHERE a.account_id = r.account_id
        AND a.confirmed_round_id = r.round_id)
  AND NOT EXISTS (
      SELECT 1 FROM backup_copies AS c
      WHERE c.account_id = r.account_id
        AND c.round_id = r.round_id);

-- The confirmed rounds of a vault. The API reads it, so it names only the
-- columns that role is granted.
-- name: BackupRoundSelectConfirmedByVault :many
SELECT account_id, round_id, vault_hash, key_set_hash, certificate_file
FROM backup_rounds
WHERE vault_id = sqlc.arg('vault_id')
  AND state = 'confirmed'
ORDER BY account_id, round_id;

-- The key sets of the confirmed rounds of a vault, by round and seat.
-- name: BackupRoundKeySelectConfirmedByVault :many
SELECT k.account_id, k.round_id, k.seat, k.signer_id, k.issue, k.public_key
FROM backup_round_keys AS k
JOIN backup_rounds AS r ON r.account_id = k.account_id AND r.round_id = k.round_id
WHERE r.vault_id = sqlc.arg('vault_id')
  AND r.state = 'confirmed'
ORDER BY k.account_id, k.round_id, k.seat COLLATE "C";

-- The seats of the copies the node holds of the confirmed rounds of a vault.
-- name: BackupCopySelectConfirmedSeatsByVault :many
SELECT c.account_id, c.round_id, c.seat
FROM backup_copies AS c
JOIN backup_rounds AS r ON r.account_id = c.account_id AND r.round_id = c.round_id
WHERE r.vault_id = sqlc.arg('vault_id')
  AND r.state = 'confirmed'
ORDER BY c.account_id, c.round_id, c.seat COLLATE "C";

-- name: BackupCopySelect :many
SELECT *
FROM backup_copies
WHERE account_id = sqlc.arg('account_id')
  AND round_id = sqlc.arg('round_id')
ORDER BY seat COLLATE "C";

-- name: BackupCopyInsert :exec
INSERT INTO backup_copies (
    account_id,
    round_id,
    seat,
    signer_id,
    backup_hash,
    own_public_share,
    canonical,
    identity_signature,
    stored_at
) VALUES (
    sqlc.arg('account_id'),
    sqlc.arg('round_id'),
    sqlc.arg('seat'),
    sqlc.arg('signer_id'),
    sqlc.arg('backup_hash'),
    sqlc.arg('own_public_share'),
    sqlc.arg('canonical'),
    sqlc.arg('identity_signature'),
    sqlc.arg('stored_at')
);

-- The copies of the listed seats in the account's rounds older than the one
-- named; a newer round and another seat keep theirs.
-- name: BackupCopyDeleteOlder :execrows
DELETE FROM backup_copies
WHERE account_id = sqlc.arg('account_id')
  AND seat = ANY (sqlc.arg('seats')::text[])
  AND round_id < sqlc.arg('round_id');

-- name: BackupPinSelect :many
SELECT *
FROM backup_pins
WHERE account_id = sqlc.arg('account_id')
ORDER BY seat COLLATE "C";

-- A seat is pinned once; the first pin stays.
-- name: BackupPinInsert :execrows
INSERT INTO backup_pins (
    account_id,
    seat,
    own_public_share,
    pinned_at
) VALUES (
    sqlc.arg('account_id'),
    sqlc.arg('seat'),
    sqlc.arg('own_public_share'),
    sqlc.arg('pinned_at')
)
ON CONFLICT (account_id, seat) DO NOTHING;

-- A mismatch is recorded once per account and seat.
-- name: BackupPinMarkMismatch :execrows
UPDATE backup_pins
SET mismatch_recorded_at = sqlc.arg('recorded_at')
WHERE account_id = sqlc.arg('account_id')
  AND seat = sqlc.arg('seat')
  AND mismatch_recorded_at IS NULL;
