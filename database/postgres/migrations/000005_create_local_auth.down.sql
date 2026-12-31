SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- The initialization row goes with its table.
DROP TABLE public.auth_totp;
DROP TABLE public.auth_sessions;
DROP TABLE public.auth_settings;
DROP TABLE public.auth_users;
