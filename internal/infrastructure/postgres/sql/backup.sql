-- The backup rounds of the accounts this node takes part in backing up, their
-- recovery key sets, the copies the node holds and the pins of each seat's
-- own public share. Rounds of an account are ordered by round_id.

-- name: BackupAccountFind :one
SELECT *
FROM backup_accounts
WHERE account_id = sqlc.arg('account_id');

-- One row per account. The vault an account belongs to never changes: a row
-- of another vault is left as it is and nothing is written. The greatest
-- round id never moves back, and the newest confirmed round moves only to a
-- greater id: a lower or absent one leaves the round and its target as
-- stored.
--
-- As for RecoveryKeyInsert in recovery_keys.sql, nothing is recorded for a
-- joining vault or a vault with no row (VaultDeleteUndecidedJoining in
-- vaults.sql).
-- name: BackupAccountUpsert :one
WITH target AS (
    SELECT v.vault_id
    FROM vaults AS v
    WHERE v.vault_id = sqlc.arg('vault_id')
      AND v.state <> 'joining'
), stored AS (
    INSERT INTO backup_accounts (
        account_id,
        vault_id,
        greatest_round_id,
        confirmed_round_id,
        confirmed_target,
        updated_at
    )
    SELECT sqlc.arg('account_id'),
           target.vault_id,
           sqlc.arg('greatest_round_id'),
           sqlc.narg('confirmed_round_id'),
           sqlc.narg('confirmed_target'),
           sqlc.arg('updated_at')
    FROM target
    ON CONFLICT (account_id) DO UPDATE
    SET greatest_round_id = GREATEST(backup_accounts.greatest_round_id, EXCLUDED.greatest_round_id),
        confirmed_round_id = CASE
            WHEN backup_accounts.confirmed_round_id IS NULL
              OR EXCLUDED.confirmed_round_id > backup_accounts.confirmed_round_id
            THEN EXCLUDED.confirmed_round_id
            ELSE backup_accounts.confirmed_round_id END,
        confirmed_target = CASE
            WHEN backup_accounts.confirmed_round_id IS NULL
              OR EXCLUDED.confirmed_round_id > backup_accounts.confirmed_round_id
            THEN EXCLUDED.confirmed_target
            ELSE backup_accounts.confirmed_target END,
        updated_at = EXCLUDED.updated_at
    WHERE backup_accounts.vault_id = EXCLUDED.vault_id
    RETURNING backup_accounts.account_id
)
SELECT EXISTS (SELECT 1 FROM target) AS admitted,
       EXISTS (SELECT 1 FROM stored) AS written;

-- name: BackupRoundFind :one
SELECT *
FROM backup_rounds
WHERE account_id = sqlc.arg('account_id')
  AND round_id = sqlc.arg('round_id');

-- A round is stored when the node starts taking part in it; its later states
-- are reached only by the statements that move it. It is stored only under
-- the vault the account's backup record names: no row is written otherwise.
-- name: BackupRoundInsert :execrows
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
)
SELECT a.account_id,
       sqlc.arg('round_id'),
       a.vault_id,
       sqlc.arg('vault_hash'),
       sqlc.arg('key_set_hash'),
       sqlc.arg('certificate_hash'),
       sqlc.arg('certificate_file'),
       'started',
       sqlc.arg('own_copy_canonical'),
       sqlc.arg('own_copy_signature'),
       sqlc.arg('started_at')
FROM backup_accounts AS a
WHERE a.account_id = sqlc.arg('account_id')
  AND a.vault_id = sqlc.arg('vault_id');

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

-- The account's stored attested rounds of one vault version and one account
-- certificate, whatever their order against the newest round the node
-- confirmed: a copy goes only when a newer confirmed round holds a copy of
-- the same seat, so an older attested round may keep copies for good, and
-- every stored one counts. Rounds of a certificate the account left are not
-- counted: a hub supersedes them without a result, so they would hold the
-- limit of the certificate the account runs under for good. The primary
-- key's account prefix serves it, and an account holds few rounds.
-- name: BackupRoundCountUnconfirmed :one
SELECT count(*)
FROM backup_rounds
WHERE account_id = sqlc.arg('account_id')
  AND state = 'attested'
  AND vault_hash = sqlc.arg('vault_hash')
  AND certificate_hash = sqlc.arg('certificate_hash');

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
SELECT account_id, round_id, vault_hash, key_set_hash, certificate_hash, certificate_file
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

-- The copy of a seat of an account with a backup hash, with the vault, the
-- version and the key set hash of the round it was stored under. A copy is
-- bound to its round, so the hash names at most one row; the newest round
-- is read should two rounds ever hold one. backup_copies_seat_idx serves the
-- account and seat.
-- name: BackupCopyFindForRestore :one
SELECT c.round_id,
       c.canonical,
       c.identity_signature,
       r.vault_id,
       r.vault_hash,
       r.key_set_hash
FROM backup_copies AS c
JOIN backup_rounds AS r ON r.account_id = c.account_id AND r.round_id = c.round_id
WHERE c.account_id = sqlc.arg('account_id')
  AND c.seat = sqlc.arg('seat')
  AND c.backup_hash = sqlc.arg('backup_hash')
ORDER BY c.round_id DESC
LIMIT 1;

-- The copies this node holds of one account in one vault, at most one past
-- what one list carries; served by backup_accounts_pkey and
-- backup_copies_seat_idx.
-- name: BackupCopySelectForInventory :many
SELECT c.seat, c.backup_hash
FROM backup_copies AS c
JOIN backup_accounts AS a ON a.account_id = c.account_id
WHERE c.account_id = sqlc.arg('account_id')
  AND a.vault_id = sqlc.arg('vault_id')
ORDER BY c.seat, c.round_id
LIMIT 1025;

-- Whether the node holds any copy of a seat of an account, in any round.
-- name: BackupCopyExistsForSeat :one
SELECT EXISTS (
    SELECT 1
    FROM backup_copies
    WHERE account_id = sqlc.arg('account_id')
      AND seat = sqlc.arg('seat')
) AS found;

-- Every own public share the node stores for a seat of an account, in a
-- copy of any round or in the seat's pin, once each; served by the account
-- prefix of backup_copies_seat_idx and backup_pins_pkey.
-- name: BackupCopySelectSeatShares :many
SELECT DISTINCT c.seat, c.own_public_share
FROM backup_copies AS c
WHERE c.account_id = sqlc.arg('account_id')
UNION
SELECT p.seat, p.own_public_share
FROM backup_pins AS p
WHERE p.account_id = sqlc.arg('account_id')
ORDER BY seat, own_public_share;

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

-- The copies of the listed seats in the account's rounds older than the
-- given round, and only once the node confirmed that round: a copy goes only
-- where the confirmed round holds a copy of the same seat. A newer round,
-- another seat and a seat the confirmed round holds no copy of keep theirs;
-- a round that is not confirmed, or not stored, deletes nothing.
-- name: BackupCopyDeleteOlder :execrows
DELETE FROM backup_copies AS c
WHERE c.account_id = sqlc.arg('account_id')
  AND c.seat = ANY (sqlc.arg('seats')::text[])
  AND c.round_id < sqlc.arg('round_id')
  AND EXISTS (
      SELECT 1 FROM backup_rounds AS r
      WHERE r.account_id = c.account_id
        AND r.round_id = sqlc.arg('round_id')
        AND r.state = 'confirmed')
  AND EXISTS (
      SELECT 1 FROM backup_copies AS newer
      WHERE newer.account_id = c.account_id
        AND newer.round_id = sqlc.arg('round_id')
        AND newer.seat = c.seat);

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
