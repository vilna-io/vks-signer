SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- lint:default-ok the down restores the defaults the applied files declared
ALTER TABLE public.accounts ALTER COLUMN key_epoch SET DEFAULT 0;
-- lint:default-ok the down restores the defaults the applied files declared
ALTER TABLE public.audit_events ALTER COLUMN actor_kind SET DEFAULT 'historical_unknown';
-- lint:default-ok the down restores the defaults the applied files declared
ALTER TABLE public.auth_settings
    ALTER COLUMN totp_policy SET DEFAULT 'optional',
    ALTER COLUMN policy_version SET DEFAULT 1;

ALTER TABLE public.auth_totp
    RENAME CONSTRAINT auth_totp_kind_shape_check TO auth_totp_check;
ALTER TABLE public.auth_sessions
    RENAME CONSTRAINT auth_sessions_idle_window_check TO auth_sessions_check1;
ALTER TABLE public.auth_sessions
    RENAME CONSTRAINT auth_sessions_expiry_window_check TO auth_sessions_check;
ALTER TABLE public.auth_settings
    RENAME CONSTRAINT auth_settings_initialization_shape_check TO auth_settings_check;
ALTER TABLE public.auth_users
    RENAME CONSTRAINT auth_users_state_shape_check TO auth_users_check1;
ALTER TABLE public.auth_users
    RENAME CONSTRAINT auth_users_updated_after_created_check TO auth_users_check;
