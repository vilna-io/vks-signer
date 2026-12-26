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

-- name: AccountFindByAccountID :one
SELECT *
FROM accounts
WHERE account_id = sqlc.arg('account_id');

-- name: AccountGetLockByAccountID :one
SELECT *
FROM accounts
WHERE account_id = sqlc.arg('account_id')
FOR UPDATE;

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
-- those in provisioning or active, and, once each, every account without a
-- provisioning or active row that has a transfer try or an acceptance above
-- key epoch zero. Failed accounts remain retained and visible in listing
-- totals; an acceptance at key epoch zero is of an account the node created,
-- which counts through its own row. The acceptances are read through
-- account_acceptances_successor_idx.
SELECT ((
    SELECT count(*)
    FROM accounts
    WHERE state IN ('provisioning', 'active')
) + (
    SELECT count(*)
    FROM (
        SELECT t.account_id FROM transfer_tries AS t
        UNION
        SELECT r.account_id FROM account_acceptances AS r WHERE r.key_epoch >= 1
    ) AS pending
    WHERE NOT EXISTS (
        SELECT 1
        FROM accounts AS a
        WHERE a.account_id = pending.account_id
          AND a.state IN ('provisioning', 'active')
    )
))::bigint AS count;

-- name: AccountHasTransferState :one
-- Reports whether the node holds a history row or a transfer try of the
-- account: the account exists elsewhere, so a manifest of it at epoch 0 is
-- not a key generation.
SELECT (EXISTS (
    SELECT 1
    FROM account_history AS h
    WHERE h.account_id = sqlc.arg('account_id')
) OR EXISTS (
    SELECT 1
    FROM transfer_tries AS t
    WHERE t.account_id = sqlc.arg('account_id')
))::boolean AS found;

-- name: AccountCountUnfinishedByVault :one
-- Counts the accounts of one vault whose key generation has not finished. The
-- state literal is the one accounts_one_provisioning_per_vault_key indexes, so
-- the admission gate and the index that backstops it ask the same question.
SELECT count(*)
FROM accounts
WHERE vault_id = sqlc.arg('vault_id') AND state = 'provisioning';

-- name: AccountSelectByVaultID :many
-- Lists the accounts of one vault that hold or are generating a key:
-- provisioning and active. A failed account has no key a later vault version
-- could leave unsigned. Ordered by account id so every reader sees one order.
SELECT *
FROM accounts
WHERE vault_id = sqlc.arg('vault_id') AND state IN ('provisioning', 'active')
ORDER BY account_id;

-- The projection update names exactly the columns the signer process holds
-- UPDATE privilege on (migration 000002): state, key_epoch, public_key,
-- address, active_certificate_hash, failure_code, updated_at. The manager's half of the
-- row -- the vault binding and the manifest -- is not writable through this
-- statement by design.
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
