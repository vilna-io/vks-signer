SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- The table-level CHECKs of the local-auth tables were written without a name,
-- so PostgreSQL named them auth_users_check, auth_users_check1,
-- auth_settings_check, auth_sessions_check, auth_sessions_check1 and
-- auth_totp_check. A name that says what the constraint holds is what an error
-- report and a schema review read. Renaming changes metadata only: no row is
-- read, no value changes, and nothing in the code matches a CHECK by name.
-- The column-level CHECKs already carry the <table>_<column>_check name
-- PostgreSQL generates for them and are left as they are.
ALTER TABLE public.auth_users
    RENAME CONSTRAINT auth_users_check TO auth_users_updated_after_created_check;
ALTER TABLE public.auth_users
    RENAME CONSTRAINT auth_users_check1 TO auth_users_state_shape_check;
ALTER TABLE public.auth_settings
    RENAME CONSTRAINT auth_settings_check TO auth_settings_initialization_shape_check;
ALTER TABLE public.auth_sessions
    RENAME CONSTRAINT auth_sessions_check TO auth_sessions_expiry_window_check;
ALTER TABLE public.auth_sessions
    RENAME CONSTRAINT auth_sessions_check1 TO auth_sessions_idle_window_check;
ALTER TABLE public.auth_totp
    RENAME CONSTRAINT auth_totp_check TO auth_totp_kind_shape_check;

-- A column default is the schema deciding a value the domain owns. Each one
-- below is dropped because every statement that inserts into its table names
-- the column:
--   accounts.key_epoch         AccountInsert (sql/accounts.sql) writes it;
--   audit_events.actor_kind    AuditEventInsert (sql/audit_events.sql) writes it,
--                              and 000016's default only backfilled the rows
--                              that predate the actor columns;
--   auth_settings.totp_policy and policy_version
--                              the singleton row is inserted once, by 000015,
--                              which this migration follows; every statement
--                              after it is an UPDATE.
-- The defaults of settings.hub_name, hub_name_status and max_accounts stay: the
-- API role's INSERT privilege names only its own columns of that table, so the
-- Hub-owned half of a fresh row has to come from the schema, and a default is
-- the only way the schema can supply it without granting that role a column it
-- must never write.
ALTER TABLE public.accounts ALTER COLUMN key_epoch DROP DEFAULT;
ALTER TABLE public.audit_events ALTER COLUMN actor_kind DROP DEFAULT;
ALTER TABLE public.auth_settings
    ALTER COLUMN totp_policy DROP DEFAULT,
    ALTER COLUMN policy_version DROP DEFAULT;
