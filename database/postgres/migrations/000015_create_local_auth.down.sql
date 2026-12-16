SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

DROP TABLE auth_totp;
DROP TABLE auth_sessions;
DROP TABLE auth_settings;
DROP TABLE auth_users;
