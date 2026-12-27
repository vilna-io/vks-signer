-- Insert refused intents directly in their terminal state. The kind constraint
-- permits an unsupported kind only with its refusal code, never as pending.
-- Accepted intents have no failure_code.
-- name: TransactionInsert :one
INSERT INTO transactions (
    intent_id,
    account_id,
    key_epoch,
    kind,
    chain_gid,
    state,
    intent_bytes,
    intent_hash,
    view,
    failure_code,
    received_at,
    expires_at,
    created_at,
    updated_at
) VALUES (
    sqlc.arg('intent_id'),
    sqlc.arg('account_id'),
    sqlc.arg('key_epoch'),
    sqlc.arg('kind'),
    sqlc.arg('chain_gid'),
    sqlc.arg('state'),
    sqlc.arg('intent_bytes'),
    sqlc.arg('intent_hash'),
    sqlc.arg('view'),
    sqlc.narg('failure_code'),
    sqlc.arg('received_at'),
    sqlc.arg('expires_at'),
    sqlc.arg('created_at'),
    sqlc.arg('updated_at')
)
ON CONFLICT DO NOTHING
RETURNING *;

-- name: TransactionFindByIntentID :one
SELECT *
FROM transactions
WHERE intent_id = sqlc.arg('intent_id');

-- name: TransactionGetLockByIntentID :one
SELECT *
FROM transactions
WHERE intent_id = sqlc.arg('intent_id')
FOR UPDATE;

-- The transaction a signing attempt signs, read without a lock by the unit
-- that ends the attempt, which then locks it by its intent. A transaction
-- repointed at a replacement names the replacement instead, and this finds
-- nothing for the attempt it left. transactions_signing_attempt_key serves
-- the read.
-- name: TransactionFindBySigningAttempt :one
SELECT *
FROM transactions
WHERE signing_attempt_id = sqlc.arg('signing_attempt_id');

-- One transaction's failure, from the state its caller read under its lock:
-- the closure of a signing row whose attempt ended after its account moved
-- to another key epoch. The row keeps its decision and its attempt.
-- name: TransactionUpdateFailure :execrows
UPDATE transactions
SET state = sqlc.arg('state'),
    failure_code = sqlc.arg('failure_code'),
    updated_at = sqlc.arg('updated_at')
WHERE intent_id = sqlc.arg('intent_id')
  AND state = sqlc.arg('expected_state');

-- name: TransactionUpdateDecision :execrows
UPDATE transactions
SET state = sqlc.arg('state'),
    decision = sqlc.arg('decision'),
    decision_source = sqlc.arg('decision_source'),
    decision_artifact_bytes = sqlc.arg('decision_artifact_bytes'),
    decision_artifact_hash = sqlc.arg('decision_artifact_hash'),
    decided_at = sqlc.arg('decided_at'),
    updated_at = sqlc.arg('updated_at')
WHERE intent_id = sqlc.arg('intent_id');

-- The predicate is the remint rule in the database, not only in the code above
-- it: the row may be repointed only from the attempt the caller read under its
-- own lock. A second writer that repointed it in between matches nothing here,
-- so the update affects no row and the caller refuses instead of overwriting a
-- pointer it never saw.
-- name: TransactionUpdateSigningAttempt :execrows
UPDATE transactions
SET state = 'signing',
    signing_attempt_id = sqlc.arg('signing_attempt_id'),
    signing_attempt_kind = 'signing',
    updated_at = sqlc.arg('updated_at')
WHERE intent_id = sqlc.arg('intent_id')
  AND signing_attempt_id IS NOT DISTINCT FROM sqlc.narg('previous_attempt_id');

-- The predicate is the second half of the same rule the repoint above states:
-- a result is stored only while the row is still signing and still points at
-- the very attempt that produced it. A signing attempt's deadline is enforced
-- on inbound envelopes only, so a local computation can finish after the Hub
-- expired it and repointed the transaction at a replacement -- and the result
-- it then hands in belongs to nothing. The lifecycle CHECK can require
-- signing_attempt_id IS NOT NULL for signed but cannot bind it to the attempt
-- that produced the payload; this can.
-- name: TransactionUpdateResult :execrows
UPDATE transactions
SET state = 'signed',
    raw_transaction = sqlc.arg('raw_transaction'),
    transaction_hash = sqlc.arg('transaction_hash'),
    result_payload_bytes = sqlc.arg('result_payload_bytes'),
    result_payload_hash = sqlc.arg('result_payload_hash'),
    result_form = sqlc.arg('result_form'),
    failure_code = NULL,
    failure_detail = NULL,
    updated_at = sqlc.arg('updated_at')
WHERE intent_id = sqlc.arg('intent_id')
  AND state = 'signing'
  AND signing_attempt_id = sqlc.arg('signing_attempt_id');

-- Participation changes only state/time while the current attempt is signing.
-- name: TransactionUpdateParticipation :execrows
UPDATE transactions
SET state = 'participation_completed',
    updated_at = sqlc.arg('updated_at')
WHERE intent_id = sqlc.arg('intent_id')
  AND state = 'signing'
  AND signing_attempt_id = sqlc.arg('signing_attempt_id');

-- name: TransactionSelectAll :many
SELECT *
FROM transactions
WHERE coalesce(cardinality(sqlc.arg('states')::text[]), 0) = 0 OR state = ANY(sqlc.arg('states')::text[])
ORDER BY
    CASE WHEN sqlc.arg('order_by')::text = 'received_at' AND NOT sqlc.arg('order_desc')::boolean
        THEN received_at END ASC,
    CASE WHEN sqlc.arg('order_by')::text = 'received_at' AND sqlc.arg('order_desc')::boolean
        THEN received_at END DESC,
    CASE WHEN sqlc.arg('order_by')::text = 'expires_at' AND NOT sqlc.arg('order_desc')::boolean
        THEN expires_at END ASC,
    CASE WHEN sqlc.arg('order_by')::text = 'expires_at' AND sqlc.arg('order_desc')::boolean
        THEN expires_at END DESC,
    CASE WHEN sqlc.arg('order_by')::text = 'state' AND NOT sqlc.arg('order_desc')::boolean
        THEN state END ASC,
    CASE WHEN sqlc.arg('order_by')::text = 'state' AND sqlc.arg('order_desc')::boolean
        THEN state END DESC,
    CASE WHEN NOT sqlc.arg('order_desc')::boolean THEN intent_id END ASC,
    CASE WHEN sqlc.arg('order_desc')::boolean THEN intent_id END DESC
LIMIT sqlc.arg('page_limit')::bigint OFFSET sqlc.arg('page_offset')::bigint;

-- name: TransactionCount :one
SELECT count(*)
FROM transactions
WHERE coalesce(cardinality(sqlc.arg('states')::text[]), 0) = 0 OR state = ANY(sqlc.arg('states')::text[]);

-- The sweep half of the expiry rule, as it applies to a transaction intent:
-- an intent whose window elapsed expires with a failure code, because
-- transactions_lifecycle_shape_check demands one in the expired state -- an
-- expired intent failed to be decided or signed in time, and the code is the
-- reason a reader will see. The decision, attempt and result columns are left
-- exactly as the state's three allowed shapes admit.
--
-- One call retires at most batch_limit intents, the longest overdue first. The
-- rows are locked SKIP LOCKED, so a decision in flight on an intent (which
-- holds its row) is left for the next sweep rather than waited for, and two
-- sweeps running at once take disjoint batches. The caller repeats while a
-- batch comes back full.
-- name: TransactionExpireSweep :execrows
UPDATE transactions
SET state = 'expired',
    failure_code = 'expired',
    updated_at = sqlc.arg('now')
WHERE intent_id IN (
    SELECT due.intent_id
    FROM transactions AS due
    WHERE due.state IN ('pending_decision', 'approved')
      AND due.expires_at <= sqlc.arg('now')
    ORDER BY due.expires_at, due.intent_id
    LIMIT sqlc.arg('batch_limit')::bigint
    FOR UPDATE SKIP LOCKED
);

-- The switch of an account closes its transactions bound to another key
-- epoch that no attempt signs yet: nothing signs them any more, since a
-- signing attempt of another key epoch fails before any share is opened.
-- An undecided row takes the failed shape without a decision, an approved
-- one the failed shape with its approval and no attempt. The read is served
-- by transactions_switch_closure_idx, whose predicate the state list implies,
-- so it reads the account's open rows and none of its ended history.
-- name: TransactionFailOfOtherEpochs :execrows
UPDATE transactions
SET state = 'failed',
    failure_code = sqlc.arg('code'),
    updated_at = sqlc.arg('now')
WHERE account_id = sqlc.arg('account_id')
  AND key_epoch <> sqlc.arg('key_epoch')
  AND state IN ('pending_decision', 'approved');

-- The switch of an account closes its signing transactions bound to another
-- key epoch whose signing attempt ended without success: no replacement can
-- sign them and no result comes. A signing row whose attempt is live is
-- left to it, so that a result it produces is still stored. The row keeps
-- its attempt. The read is served by transactions_switch_closure_idx, whose
-- predicate the signing state implies, so it reads the account's open rows
-- and none of its ended history; the join reads the attempt by the columns of
-- transactions_signing_attempt_identity_fkey and locks no attempt row.
-- name: TransactionFailSigningOfOtherEpochs :execrows
UPDATE transactions AS t
SET state = 'failed',
    failure_code = sqlc.arg('code'),
    updated_at = sqlc.arg('now')
FROM ceremony_attempts AS a
WHERE t.account_id = sqlc.arg('account_id')
  AND t.key_epoch <> sqlc.arg('key_epoch')
  AND t.state = 'signing'
  AND a.attempt_id = t.signing_attempt_id
  AND a.account_id = t.account_id
  AND a.key_epoch = t.key_epoch
  AND a.kind = t.signing_attempt_kind
  AND a.state IN ('failed', 'expired', 'native_state_lost');

-- The restart reconciliation closes, before it ends the attempts a stopped
-- process left live, every signing transaction bound to a key epoch other
-- than its account row's whose signing attempt is still pending or running:
-- such an attempt fails at once, since its key epoch is not the account's,
-- and the bulk mark that follows in the same unit ends it without success,
-- so no result can come for the transaction. A transaction whose attempt
-- ended already was closed by the switch or by the unit that ended the
-- attempt, and one of the account's current key epoch is left to its
-- attempt. The statement is driven from the live attempts, which
-- ceremony_attempts_due_idx holds, so it reads no ended history: it reaches
-- the transaction by transactions_signing_attempt_key and the account by
-- its primary key. It runs before the worker serves, so no unit of the
-- worker runs beside it, and the API process, which may run beside it,
-- decides only undecided rows and writes no signing row; it locks no attempt
-- or account row.
-- name: TransactionFailSigningLeftBehind :execrows
UPDATE transactions AS t
SET state = 'failed',
    failure_code = sqlc.arg('code'),
    updated_at = sqlc.arg('now')
FROM ceremony_attempts AS a, accounts AS c
WHERE a.state IN ('pending', 'running')
  AND t.signing_attempt_id = a.attempt_id
  AND t.account_id = a.account_id
  AND t.key_epoch = a.key_epoch
  AND t.signing_attempt_kind = a.kind
  AND t.state = 'signing'
  AND c.account_id = t.account_id
  AND t.key_epoch <> c.key_epoch;
