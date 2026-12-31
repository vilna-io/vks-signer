-- The node's three window counts of each account, one row per account. A
-- take counts one more within the count's window and returns the count; no
-- row back means the count is at the limit. A count whose window ended
-- counts as none: the take starts it again at one with expires_at as its
-- end. A count that goes on keeps its end. A new row starts the other two
-- counts at zero, ended at now.

-- name: AccountCountsTakeRun :one
INSERT INTO account_counts (
    account_id,
    runs,
    runs_expire_at,
    self_tests,
    self_tests_expire_at,
    acceptances,
    acceptances_expire_at,
    updated_at
) VALUES (
    sqlc.arg('account_id'),
    1,
    sqlc.arg('expires_at'),
    0,
    sqlc.arg('now'),
    0,
    sqlc.arg('now'),
    sqlc.arg('now')
)
ON CONFLICT (account_id) DO UPDATE
SET runs = CASE WHEN account_counts.runs_expire_at <= sqlc.arg('now') THEN 1
              ELSE account_counts.runs + 1 END,
    runs_expire_at = CASE WHEN account_counts.runs_expire_at <= sqlc.arg('now') THEN sqlc.arg('expires_at')
                        ELSE account_counts.runs_expire_at END,
    updated_at = sqlc.arg('now')
WHERE account_counts.runs_expire_at <= sqlc.arg('now')
   OR account_counts.runs < sqlc.arg('limit')::integer
RETURNING runs;

-- name: AccountCountsTakeSelfTest :one
INSERT INTO account_counts (
    account_id,
    runs,
    runs_expire_at,
    self_tests,
    self_tests_expire_at,
    acceptances,
    acceptances_expire_at,
    updated_at
) VALUES (
    sqlc.arg('account_id'),
    0,
    sqlc.arg('now'),
    1,
    sqlc.arg('expires_at'),
    0,
    sqlc.arg('now'),
    sqlc.arg('now')
)
ON CONFLICT (account_id) DO UPDATE
SET self_tests = CASE WHEN account_counts.self_tests_expire_at <= sqlc.arg('now') THEN 1
              ELSE account_counts.self_tests + 1 END,
    self_tests_expire_at = CASE WHEN account_counts.self_tests_expire_at <= sqlc.arg('now') THEN sqlc.arg('expires_at')
                        ELSE account_counts.self_tests_expire_at END,
    updated_at = sqlc.arg('now')
WHERE account_counts.self_tests_expire_at <= sqlc.arg('now')
   OR account_counts.self_tests < sqlc.arg('limit')::integer
RETURNING self_tests;

-- name: AccountCountsTakeAcceptance :one
INSERT INTO account_counts (
    account_id,
    runs,
    runs_expire_at,
    self_tests,
    self_tests_expire_at,
    acceptances,
    acceptances_expire_at,
    updated_at
) VALUES (
    sqlc.arg('account_id'),
    0,
    sqlc.arg('now'),
    0,
    sqlc.arg('now'),
    1,
    sqlc.arg('expires_at'),
    sqlc.arg('now')
)
ON CONFLICT (account_id) DO UPDATE
SET acceptances = CASE WHEN account_counts.acceptances_expire_at <= sqlc.arg('now') THEN 1
              ELSE account_counts.acceptances + 1 END,
    acceptances_expire_at = CASE WHEN account_counts.acceptances_expire_at <= sqlc.arg('now') THEN sqlc.arg('expires_at')
                        ELSE account_counts.acceptances_expire_at END,
    updated_at = sqlc.arg('now')
WHERE account_counts.acceptances_expire_at <= sqlc.arg('now')
   OR account_counts.acceptances < sqlc.arg('limit')::integer
RETURNING acceptances;

-- The counts of the account at now; a count whose window ended counts none,
-- as a take treats it, and an account with no row counts none of each.
-- name: AccountCountsGet :one
SELECT COALESCE((
    SELECT CASE WHEN c.runs_expire_at > sqlc.arg('now') THEN c.runs ELSE 0 END
    FROM account_counts AS c WHERE c.account_id = sqlc.arg('account_id')
), 0)::integer AS runs,
COALESCE((
    SELECT CASE WHEN c.self_tests_expire_at > sqlc.arg('now') THEN c.self_tests ELSE 0 END
    FROM account_counts AS c WHERE c.account_id = sqlc.arg('account_id')
), 0)::integer AS self_tests,
COALESCE((
    SELECT CASE WHEN c.acceptances_expire_at > sqlc.arg('now') THEN c.acceptances ELSE 0 END
    FROM account_counts AS c WHERE c.account_id = sqlc.arg('account_id')
), 0)::integer AS acceptances;
