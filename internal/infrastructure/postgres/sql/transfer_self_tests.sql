-- The self-tests of transfer tries the node adopted, one per try and quorum,
-- and the count of self-tests per account.

-- A self-test is adopted pending, its quorum sorted and carried as text,
-- which the exec query mode sends without a type description. A repeat of a
-- stored attempt id stores nothing. A self-test of a try that was replaced
-- or deleted fails on transfer_self_tests_try_fkey, a second one of the try
-- for its quorum on
-- transfer_self_tests_quorum_key, and a second live one of the try on
-- transfer_self_tests_one_live_per_try.
-- name: TransferSelfTestInsert :execrows
INSERT INTO transfer_self_tests (
    attempt_id,
    account_id,
    key_epoch,
    try_attempt_id,
    quorum_signer_ids,
    state,
    request_bytes,
    request_hash,
    expires_at,
    parent_expires_at,
    created_at,
    updated_at
) VALUES (
    sqlc.arg('attempt_id'),
    sqlc.arg('account_id'),
    sqlc.arg('key_epoch'),
    sqlc.arg('try_attempt_id'),
    sqlc.arg('quorum_signer_ids')::text[]::uuid[],
    'pending',
    sqlc.arg('request_bytes'),
    sqlc.arg('request_hash'),
    sqlc.arg('expires_at'),
    sqlc.arg('parent_expires_at'),
    sqlc.arg('created_at'),
    sqlc.arg('created_at')
)
ON CONFLICT (attempt_id) DO NOTHING;

-- name: TransferSelfTestFind :one
SELECT *
FROM transfer_self_tests
WHERE attempt_id = sqlc.arg('attempt_id');

-- name: TransferSelfTestGetLock :one
SELECT *
FROM transfer_self_tests
WHERE attempt_id = sqlc.arg('attempt_id')
FOR UPDATE;

-- The self-test of the try for the sorted quorum.
-- name: TransferSelfTestFindByQuorum :one
SELECT *
FROM transfer_self_tests
WHERE account_id = sqlc.arg('account_id')
  AND key_epoch = sqlc.arg('key_epoch')
  AND quorum_signer_ids = sqlc.arg('quorum_signer_ids')::text[]::uuid[];

-- name: TransferSelfTestHasLive :one
SELECT EXISTS (
    SELECT 1
    FROM transfer_self_tests
    WHERE account_id = sqlc.arg('account_id')
      AND key_epoch = sqlc.arg('key_epoch')
      AND state IN ('pending', 'running')
) AS found;

-- The pending or running self-test of the try, at most one by
-- transfer_self_tests_one_live_per_try.
-- name: TransferSelfTestFindLive :one
SELECT *
FROM transfer_self_tests
WHERE account_id = sqlc.arg('account_id')
  AND key_epoch = sqlc.arg('key_epoch')
  AND state IN ('pending', 'running');

-- A pending self-test moves to running. A running one is left as it is and
-- counts as begun, so a repeat of a run that ended unclassified runs again.
-- name: TransferSelfTestBegin :execrows
UPDATE transfer_self_tests
SET state = 'running',
    started_at = COALESCE(started_at, sqlc.arg('started_at')),
    updated_at = CASE WHEN state = 'pending' THEN sqlc.arg('started_at') ELSE updated_at END
WHERE attempt_id = sqlc.arg('attempt_id')
  AND state IN ('pending', 'running');

-- name: TransferSelfTestSucceed :execrows
UPDATE transfer_self_tests
SET state = 'succeeded',
    response_bytes = sqlc.arg('response_bytes'),
    response_hash = sqlc.arg('response_hash'),
    ended_at = sqlc.arg('ended_at'),
    updated_at = sqlc.arg('ended_at')
WHERE attempt_id = sqlc.arg('attempt_id')
  AND state = 'running';

-- A live self-test whose deadline has passed is expired. It records no
-- start instant it never had.
-- name: TransferSelfTestExpireOverdue :execrows
UPDATE transfer_self_tests
SET state = 'expired',
    error_code = 'attempt_expired',
    ended_at = sqlc.arg('now'),
    updated_at = sqlc.arg('now')
WHERE attempt_id = sqlc.arg('attempt_id')
  AND state IN ('pending', 'running')
  AND expires_at <= sqlc.arg('now');

-- A live self-test ends in the terminal state given. An expired one records
-- no start instant it never had; every other one is given the end as its
-- start when it never started.
-- name: TransferSelfTestFail :execrows
UPDATE transfer_self_tests
SET state = sqlc.arg('state'),
    error_code = sqlc.arg('error_code'),
    error_detail = sqlc.narg('error_detail'),
    started_at = CASE WHEN sqlc.arg('state') = 'expired' THEN started_at
                      ELSE COALESCE(started_at, sqlc.arg('ended_at')) END,
    ended_at = sqlc.arg('ended_at'),
    updated_at = sqlc.arg('ended_at')
WHERE attempt_id = sqlc.arg('attempt_id')
  AND state IN ('pending', 'running');

-- name: TransferSelfTestMarkNonTerminalNativeStateLost :execrows
UPDATE transfer_self_tests
SET state = 'native_state_lost',
    error_code = 'native_state_lost',
    error_detail = 'the signer process restarted while this self-test was live',
    started_at = COALESCE(started_at, sqlc.arg('ended_at')),
    ended_at = sqlc.arg('ended_at'),
    updated_at = sqlc.arg('ended_at')
WHERE state IN ('pending', 'running');

-- The try a self-test belongs to, by the self-test's foreign key.
-- name: TransferSelfTestTry :one
SELECT transfer_tries.*
FROM transfer_tries
JOIN transfer_self_tests
  ON transfer_self_tests.account_id = transfer_tries.account_id
 AND transfer_self_tests.key_epoch = transfer_tries.key_epoch
 AND transfer_self_tests.try_attempt_id = transfer_tries.attempt_id
WHERE transfer_self_tests.attempt_id = sqlc.arg('attempt_id');

-- A take counts one self-test of the account and returns the count; no row
-- means the count is at its cap, whatever the key epoch of the try that
-- takes it. The try that takes it is the account's one try, which the unit
-- holds locked; without one key_epoch is null and the take fails. A count
-- whose end has passed and the sweep has not deleted yet counts as absent:
-- it starts again at one with expires_at, the count's own end, thirty days
-- from this take, whatever the window of the try that took it, and with the
-- key epoch of that try. A count that goes on keeps the key epoch of the try
-- that started it.
-- name: TransferSelfTestCountTake :one
INSERT INTO transfer_self_test_counts (account_id, key_epoch, started, expires_at, updated_at)
VALUES (
    sqlc.arg('account_id'),
    (SELECT t.key_epoch FROM transfer_tries AS t WHERE t.account_id = sqlc.arg('account_id')),
    1,
    sqlc.arg('expires_at'),
    sqlc.arg('now')
)
ON CONFLICT (account_id) DO UPDATE
SET started = CASE WHEN transfer_self_test_counts.expires_at <= sqlc.arg('now') THEN 1
                   ELSE transfer_self_test_counts.started + 1 END,
    key_epoch = CASE WHEN transfer_self_test_counts.expires_at <= sqlc.arg('now') THEN excluded.key_epoch
                     ELSE transfer_self_test_counts.key_epoch END,
    expires_at = CASE WHEN transfer_self_test_counts.expires_at <= sqlc.arg('now') THEN sqlc.arg('expires_at')
                      ELSE transfer_self_test_counts.expires_at END,
    updated_at = sqlc.arg('now')
WHERE transfer_self_test_counts.expires_at <= sqlc.arg('now')
   OR transfer_self_test_counts.started < sqlc.arg('cap')::integer
RETURNING started;

-- The self-tests counted for the account; a count whose end has passed
-- counts none, as a take treats it.
-- name: TransferSelfTestCountStarted :one
SELECT COALESCE((
    SELECT started
    FROM transfer_self_test_counts
    WHERE account_id = sqlc.arg('account_id')
      AND expires_at > sqlc.arg('now')
), 0)::integer AS started;

-- One call deletes at most batch_limit counts whose end has passed, the
-- longest overdue first. Rows another transaction holds are left for the
-- next call, so a unit that takes a count never waits on the sweep.
-- name: TransferSelfTestCountDeleteExpired :execrows
DELETE FROM transfer_self_test_counts
WHERE account_id IN (
    SELECT due.account_id
    FROM transfer_self_test_counts AS due
    WHERE due.expires_at <= sqlc.arg('now')
    ORDER BY due.expires_at, due.account_id
    LIMIT sqlc.arg('batch_limit')::bigint
    FOR UPDATE SKIP LOCKED
);
