-- name: AccountInsert :one
INSERT INTO accounts (
    account_id,
    vault_id,
    address_format,
    chain_family,
    suite,
    key_epoch,
    state,
    manifest_canonical,
    account_manifest_hash,
    created_at,
    updated_at
) VALUES (
    sqlc.arg('account_id'),
    sqlc.arg('vault_id'),
    sqlc.arg('address_format'),
    sqlc.arg('chain_family'),
    sqlc.arg('suite'),
    sqlc.arg('key_epoch'),
    sqlc.arg('state'),
    sqlc.arg('manifest_canonical'),
    sqlc.arg('account_manifest_hash'),
    sqlc.arg('created_at'),
    sqlc.arg('updated_at')
)
-- The target is named rather than left bare, and the naming is what makes the
-- OTHER unique index reachable. Idempotency here is over the account's own
-- identity: a re-announcement of the same account converges. A bare
-- ON CONFLICT DO NOTHING would swallow accounts_one_provisioning_per_vault_key
-- as well, and a second unfinished account for one vault would silently insert
-- nothing and be reported as an unreadable row instead of the refusal it is.
ON CONFLICT (account_id) DO NOTHING
RETURNING *;

-- The row of an account the node becomes a holder of through a change of
-- access: provisioning at the change's key epoch, with the public key and
-- address of the certificate the change starts from, which the change keeps.
-- Like AccountInsert, a row of the account already stored inserts nothing.
-- name: AccountInsertMoving :one
INSERT INTO accounts (
    account_id,
    vault_id,
    address_format,
    chain_family,
    suite,
    key_epoch,
    state,
    manifest_canonical,
    account_manifest_hash,
    public_key,
    address,
    created_at,
    updated_at
) VALUES (
    sqlc.arg('account_id'),
    sqlc.arg('vault_id'),
    sqlc.arg('address_format'),
    sqlc.arg('chain_family'),
    sqlc.arg('suite'),
    sqlc.arg('key_epoch'),
    'provisioning',
    sqlc.arg('manifest_canonical'),
    sqlc.arg('account_manifest_hash'),
    sqlc.arg('public_key'),
    sqlc.arg('address'),
    sqlc.arg('created_at'),
    sqlc.arg('updated_at')
)
ON CONFLICT (account_id) DO NOTHING
RETURNING *;

-- name: AccountFindByAccountID :one
SELECT *
FROM accounts
WHERE account_id = sqlc.arg('account_id');

-- The account row lock, taken by the account service's units and by the
-- switch. A parent row is locked FOR NO KEY UPDATE unless the unit must hold
-- back inserts of rows that reference it or changes one of its keys; no unit
-- does either to the account, epoch or key material rows. FOR NO KEY UPDATE
-- conflicts with every other row lock a unit takes on the row (itself, the
-- FOR SHARE of the unit that ends a signing attempt) and leaves free the FOR
-- KEY SHARE that an insert referencing the account takes through its foreign
-- key. Units that hold the audit chain file audit events under an account
-- without holding its row (a manager's decision, an announcement store, a
-- signing result), while a unit that holds this lock
-- takes the audit chain last; under FOR UPDATE the two would wait for each
-- other in a cycle.
-- name: AccountGetLockByAccountID :one
SELECT *
FROM accounts
WHERE account_id = sqlc.arg('account_id')
FOR NO KEY UPDATE;

-- The lock of the unit that ends a signing attempt, taken before the
-- attempt's transaction row. FOR SHARE is the weakest mode the switch's FOR
-- NO KEY UPDATE conflicts with, so the unit reads the key epoch the account
-- stands on either before the switch or after it commits, never in between;
-- FOR KEY SHARE does not conflict with the switch's lock, and would let a
-- switch commit after the read and leave the transaction signing. FOR SHARE
-- does not conflict with itself, so two units that end attempts of one
-- account do not wait for each other, as they would under FOR NO KEY UPDATE.
-- Like the account row lock, it leaves free the FOR KEY SHARE that a
-- row referencing the account takes through its foreign key, which a
-- transaction unit's audit event takes while that unit holds its
-- transaction row.
-- name: AccountGetShareLockByAccountID :one
SELECT *
FROM accounts
WHERE account_id = sqlc.arg('account_id')
FOR SHARE;

-- The switch rewrites the row from the state and key epoch it judged under
-- its lock to the state of a later certificate: the projection and the
-- manifest half the signer process may update. The vault binding, address
-- format, family and suite stay. It writes no column of a non-partial
-- unique index, the only kind a foreign key can reference (accounts_pkey
-- covers account_id alone; accounts_one_provisioning_per_vault_key is
-- partial). That is the condition under which PostgreSQL takes the
-- update's row lock below a key update, so the update keeps the switch's
-- FOR NO KEY UPDATE and leaves the key share of referencing inserts free.
-- name: AccountSwitch :execrows
UPDATE accounts
SET state = 'active',
    key_epoch = sqlc.arg('key_epoch'),
    manifest_canonical = sqlc.arg('manifest_canonical'),
    account_manifest_hash = sqlc.arg('account_manifest_hash'),
    public_key = sqlc.arg('public_key'),
    address = sqlc.arg('address'),
    active_certificate_hash = sqlc.arg('active_certificate_hash'),
    failure_code = NULL,
    updated_at = sqlc.arg('updated_at')
WHERE account_id = sqlc.arg('account_id')
  AND key_epoch = sqlc.arg('expected_key_epoch')
  AND state = sqlc.arg('expected_state');

-- A holder the node becomes of an account through a change of access moves
-- its provisioning row onto the run admitted in place of an earlier one: the
-- manifest and key epoch of the new run, and the base's key and address. It
-- moves only the row of a change, provisioning above key epoch zero at the
-- key epoch the caller judged under its lock, never a key generation's.
-- name: AccountMoveProvisioning :execrows
UPDATE accounts
SET key_epoch = sqlc.arg('key_epoch'),
    manifest_canonical = sqlc.arg('manifest_canonical'),
    account_manifest_hash = sqlc.arg('account_manifest_hash'),
    public_key = sqlc.arg('public_key'),
    address = sqlc.arg('address'),
    updated_at = sqlc.arg('updated_at')
WHERE account_id = sqlc.arg('account_id')
  AND state = 'provisioning'
  AND key_epoch > 0
  AND key_epoch = sqlc.arg('expected_key_epoch');

-- name: AccountSelectAll :many
SELECT *
FROM accounts
ORDER BY
    CASE WHEN sqlc.arg('order_by')::text = 'created_at' AND NOT sqlc.arg('order_desc')::boolean
        THEN created_at END ASC,
    CASE WHEN sqlc.arg('order_by')::text = 'created_at' AND sqlc.arg('order_desc')::boolean
        THEN created_at END DESC,
    CASE WHEN sqlc.arg('order_by')::text = 'state' AND NOT sqlc.arg('order_desc')::boolean
        THEN state END ASC,
    CASE WHEN sqlc.arg('order_by')::text = 'state' AND sqlc.arg('order_desc')::boolean
        THEN state END DESC,
    CASE WHEN NOT sqlc.arg('order_desc')::boolean THEN account_id END ASC,
    CASE WHEN sqlc.arg('order_desc')::boolean THEN account_id END DESC
LIMIT sqlc.arg('page_limit')::bigint OFFSET sqlc.arg('page_offset')::bigint;

-- name: AccountCount :one
SELECT count(*)
FROM accounts;

-- name: AccountCountNonterminal :one
-- Counts the accounts which consume one of the manager's admission slots:
-- those in provisioning or active. It is the one count of the account limit,
-- read by the admission of a key generation and by the admission of a change
-- of access that makes the node a holder, each under the settings row lock.
-- The node holds one row per account, so an account being moved in counts
-- once, and an active account the node keeps holding through a change counts
-- once too. Failed accounts remain retained and visible in listing totals.
SELECT count(*)
FROM accounts
WHERE state IN ('provisioning', 'active');

-- name: AccountHoldsCertificate :one
-- Reports whether the node stores any certificate of the account: the
-- account exists elsewhere or existed here, so a manifest of it at key epoch
-- zero is not a key generation.
SELECT EXISTS (
    SELECT 1
    FROM account_certificates
    WHERE account_id = sqlc.arg('account_id')
)::boolean AS held;

-- name: AccountCountUnfinishedByVault :one
-- Counts the accounts of one vault whose key generation has not finished. The
-- predicate is the one accounts_one_provisioning_per_vault_key indexes, so
-- the admission gate and the index that backstops it ask the same question:
-- an account the node is becoming a holder of through a change of access is
-- provisioning above key epoch zero and runs no key generation.
SELECT count(*)
FROM accounts
WHERE vault_id = sqlc.arg('vault_id') AND state = 'provisioning' AND key_epoch = 0;

-- name: AccountSelectByVaultID :many
-- Lists the active accounts of one vault: the accounts a later vault version
-- could leave unsigned, each standing on the version its manifest names. A
-- provisioning account holds no key of its own version yet, whether its key
-- generation is running or the node is becoming a holder of it through a
-- change of access, and a failed account holds none. Ordered by account id
-- so every reader sees one order.
SELECT *
FROM accounts
WHERE vault_id = sqlc.arg('vault_id') AND state = 'active'
ORDER BY account_id;

-- The projection update names the projection columns the signer process
-- holds UPDATE privilege on: state, key_epoch, public_key, address,
-- active_certificate_hash, failure_code, updated_at. The manifest half of
-- the row is written by AccountSwitch, which moves an account to a later
-- certificate, and by AccountMoveProvisioning, which moves a new holder's
-- provisioning row onto a replacing run; the vault binding is not writable
-- by the signer process at all.
-- name: AccountUpdateProjection :execrows
UPDATE accounts
SET state = sqlc.arg('state'),
    key_epoch = sqlc.arg('key_epoch'),
    public_key = sqlc.narg('public_key'),
    address = sqlc.narg('address'),
    active_certificate_hash = sqlc.narg('active_certificate_hash'),
    failure_code = sqlc.narg('failure_code'),
    updated_at = sqlc.arg('updated_at')
WHERE account_id = sqlc.arg('account_id');
