-- The settings singleton: one row, written by both processes through their
-- own columns (the column grants on settings).

-- name: SettingsUpsertName :exec
-- Creates the row on the first name PUT, with the account limit a fresh row
-- carries, and renames in place afterwards, leaving the limit as it stands.
-- The statement names only the columns the api role holds INSERT privilege
-- on; the Hub-owned half of a fresh row comes from the schema's own defaults,
-- which is what keeps this role from ever writing it.
INSERT INTO settings (
    singleton,
    name,
    max_accounts,
    created_at,
    updated_at
) VALUES (
    true,
    sqlc.arg('name'),
    sqlc.arg('max_accounts'),
    sqlc.arg('now'),
    sqlc.arg('now')
)
ON CONFLICT (singleton) DO UPDATE SET
    name = EXCLUDED.name,
    updated_at = EXCLUDED.updated_at;

-- name: SettingsSetHubName :execrows
-- Records what the Hub last answered about the name. Zero rows touched means
-- no settings row exists — the manager never named this signer — which no
-- paired session can be, so the caller treats it as a no-op, not a failure.
UPDATE settings
SET hub_name = sqlc.arg('hub_name'),
    hub_name_status = sqlc.arg('hub_name_status'),
    updated_at = sqlc.arg('now')
WHERE singleton;

-- name: SettingsSetMaxAccounts :execrows
-- Moves the admission ceiling on the named row only. Zero rows touched means
-- no settings row exists — the manager never named this signer — and the
-- caller refuses rather than mints: name is NOT NULL with a length CHECK, and
-- this statement holds no name to plant one with.
UPDATE settings
SET max_accounts = sqlc.arg('max_accounts'),
    updated_at = sqlc.arg('now')
WHERE singleton;

-- name: SettingsFind :one
SELECT *
FROM settings
WHERE singleton;

-- name: SettingsLock :one
-- Takes the singleton's row lock, which is what serialises account admission:
-- the ceiling and the per-vault rule are both read-then-insert, and two
-- admissions that each read before either wrote would both pass. Every
-- admission takes this lock first, so they cannot.
--
-- The signer role may take it: Postgres requires UPDATE privilege on at least
-- one column of the locked table, and this role holds the Hub-answer half.
SELECT *
FROM settings
WHERE singleton
FOR UPDATE;
