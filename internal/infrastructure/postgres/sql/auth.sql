-- name: AuthSettings :one
SELECT * FROM auth_settings WHERE id=1;

-- name: AuthSettingsShare :one
SELECT * FROM auth_settings WHERE id=1 FOR SHARE;

-- name: AuthSettingsLock :one
SELECT * FROM auth_settings WHERE id=1 FOR UPDATE;

-- name: AuthUpdateSettings :execrows
UPDATE auth_settings SET totp_policy=$1, policy_version=$2, initialization_state=$3, initial_owner_id=$4, provisioned_at=$5 WHERE id=1;

-- name: AuthUser :one
SELECT sqlc.embed(auth_users), EXISTS (SELECT 1 FROM auth_totp WHERE auth_totp.user_id=auth_users.user_id AND kind='active') AS has_totp FROM auth_users WHERE auth_users.user_id=$1;

-- name: AuthUserLogin :one
SELECT * FROM auth_users WHERE normalized_login=lower($1::text COLLATE "C") AND state <> 'deleted';

-- name: AuthLockUsers :many
SELECT * FROM auth_users WHERE user_id=ANY(sqlc.arg(user_ids)::text[]::uuid[]) ORDER BY user_id FOR UPDATE;

-- name: AuthInsertUser :exec
INSERT INTO auth_users(user_id,login,role,state,password_phc,temporary_expires_at,credentials_version,created_at,updated_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9);

-- name: AuthUpdateUser :execrows
UPDATE auth_users SET login=$2, role=$3, state=$4, password_phc=$5, temporary_expires_at=$6, credentials_version=$7,updated_at=$8 WHERE user_id=$1 AND state <> 'deleted';

-- name: AuthSession :one
SELECT * FROM auth_sessions WHERE token_verifier=$1;

-- name: AuthLockSession :one
SELECT * FROM auth_sessions WHERE session_id=$1 FOR UPDATE;

-- name: AuthInsertSession :exec
INSERT INTO auth_sessions(session_id,token_verifier,user_id,flow,credentials_version,created_at,expires_at,idle_expires_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8);

-- name: AuthUpdateSession :execrows
UPDATE auth_sessions SET idle_expires_at=GREATEST(idle_expires_at,LEAST(sqlc.arg(idle_expires_at)::timestamptz,expires_at)) WHERE session_id=sqlc.arg(session_id) AND expires_at > sqlc.arg(now)::timestamptz AND idle_expires_at > sqlc.arg(now)::timestamptz AND credentials_version=sqlc.arg(credentials_version);

-- name: AuthDeleteSession :exec
DELETE FROM auth_sessions WHERE session_id=$1;

-- name: AuthDeleteUserSessions :exec
DELETE FROM auth_sessions WHERE user_id=$1;

-- name: AuthDeleteAllSessions :exec
DELETE FROM auth_sessions WHERE true;

-- name: AuthActiveTOTP :one
SELECT * FROM auth_totp WHERE user_id=$1 AND kind='active';

-- name: AuthDraft :one
SELECT * FROM auth_totp WHERE session_id=$1 AND generation_id=$2 AND kind='draft';

-- name: AuthDeleteDraft :exec
DELETE FROM auth_totp WHERE session_id=$1 AND kind='draft';

-- name: AuthDeleteActiveTOTP :exec
DELETE FROM auth_totp WHERE user_id=$1 AND kind='active';

-- name: AuthInsertTOTP :exec
INSERT INTO auth_totp(generation_id,user_id,session_id,kind,ciphertext,expires_at,last_accepted_step) VALUES($1,$2,$3,$4,$5,$6,$7);

-- name: AuthDeleteUserTOTP :exec
DELETE FROM auth_totp WHERE user_id=$1;

-- name: AuthDeleteAllTOTP :exec
DELETE FROM auth_totp WHERE true;

-- name: AuthAdvanceTOTPStep :execrows
UPDATE auth_totp SET last_accepted_step=$2 WHERE generation_id=$1 AND kind='active' AND last_accepted_step < $2;

-- Maintenance never waits for another auth writer's user lock. Holding the user
-- also protects session-delete cascades against factor-first credential resets.
-- name: AuthCleanupUsers :many
SELECT u.user_id FROM auth_users u
WHERE EXISTS (SELECT 1 FROM auth_sessions s WHERE s.user_id=u.user_id AND (s.expires_at <= $1 OR s.idle_expires_at <= $1))
   OR EXISTS (SELECT 1 FROM auth_totp t WHERE t.user_id=u.user_id AND t.kind='draft' AND t.expires_at <= $1)
ORDER BY u.user_id LIMIT $2 FOR UPDATE OF u SKIP LOCKED;

-- name: AuthCleanupSessions :execrows
WITH candidates AS MATERIALIZED (
    SELECT candidate.session_id FROM auth_sessions candidate
    WHERE candidate.user_id=ANY(sqlc.arg(user_ids)::text[]::uuid[])
      AND (candidate.expires_at <= sqlc.arg(expires_at) OR candidate.idle_expires_at <= sqlc.arg(expires_at))
    ORDER BY candidate.expires_at,candidate.session_id LIMIT sqlc.arg(batch_limit)
    FOR UPDATE OF candidate SKIP LOCKED
)
DELETE FROM auth_sessions s
WHERE s.session_id IN (SELECT session_id FROM candidates)
  AND s.user_id=ANY(sqlc.arg(user_ids)::text[]::uuid[])
  AND (s.expires_at <= sqlc.arg(expires_at) OR s.idle_expires_at <= sqlc.arg(expires_at));

-- name: AuthCleanupDrafts :exec
WITH candidates AS MATERIALIZED (
    SELECT candidate.generation_id FROM auth_totp candidate
    WHERE candidate.user_id=ANY(sqlc.arg(user_ids)::text[]::uuid[])
      AND candidate.kind='draft' AND candidate.expires_at <= sqlc.arg(expires_at)
    ORDER BY candidate.expires_at,candidate.generation_id LIMIT sqlc.arg(batch_limit)
    FOR UPDATE OF candidate SKIP LOCKED
)
DELETE FROM auth_totp t
WHERE t.generation_id IN (SELECT generation_id FROM candidates)
  AND t.user_id=ANY(sqlc.arg(user_ids)::text[]::uuid[])
  AND t.kind='draft' AND t.expires_at <= sqlc.arg(expires_at);

-- name: AuthCountUsers :one
SELECT count(*) FROM auth_users;

-- name: AuthListUsers :many
SELECT sqlc.embed(auth_users), EXISTS (SELECT 1 FROM auth_totp WHERE auth_totp.user_id=auth_users.user_id AND kind='active') AS has_totp FROM auth_users ORDER BY CASE WHEN @sort::text='created_at' AND NOT @descending::bool THEN created_at END ASC, CASE WHEN @sort::text='created_at' AND @descending::bool THEN created_at END DESC, CASE WHEN @sort::text='login' AND NOT @descending::bool THEN login END ASC, CASE WHEN @sort::text='login' AND @descending::bool THEN login END DESC, user_id ASC LIMIT @page_limit::bigint OFFSET @page_offset::bigint;

-- name: AuthPromoteDraft :execrows
UPDATE auth_totp SET kind='active', session_id=NULL, expires_at=NULL, last_accepted_step=$3
WHERE generation_id=$1 AND user_id=$2 AND kind='draft';
