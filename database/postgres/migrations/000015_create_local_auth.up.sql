SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

CREATE TABLE auth_users (
 user_id uuid PRIMARY KEY,
 login text NOT NULL CHECK (login COLLATE "C" ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$'),
 normalized_login text GENERATED ALWAYS AS (lower(login COLLATE "C")) STORED,
 role text NOT NULL CHECK (role IN ('owner','operator')),
 state text NOT NULL CHECK (state IN ('pending','active','deleted')),
 password_phc text,
 temporary_expires_at timestamptz,
 credentials_version bigint NOT NULL CHECK (credentials_version > 0),
 created_at timestamptz NOT NULL,
 updated_at timestamptz NOT NULL CHECK (updated_at >= created_at),
 CHECK ((state='pending' AND password_phc IS NOT NULL AND temporary_expires_at IS NOT NULL AND temporary_expires_at > created_at)
 OR (state='active' AND password_phc IS NOT NULL AND temporary_expires_at IS NULL)
 OR (state='deleted' AND role='operator' AND password_phc IS NULL AND temporary_expires_at IS NULL)),
 CHECK (password_phc IS NULL OR (octet_length(password_phc) BETWEEN 1 AND 512))
);
CREATE UNIQUE INDEX auth_users_owner ON auth_users (role) WHERE role='owner';
CREATE UNIQUE INDEX auth_users_login ON auth_users (normalized_login) WHERE state <> 'deleted';
CREATE INDEX auth_users_created ON auth_users (created_at,user_id);
CREATE INDEX auth_users_display_login ON auth_users (login,user_id);
CREATE TABLE auth_settings (
 id smallint PRIMARY KEY CHECK (id=1),
 totp_policy text NOT NULL DEFAULT 'optional' CHECK (totp_policy IN ('disabled','optional','required')),
 policy_version bigint NOT NULL DEFAULT 1 CHECK (policy_version > 0),
 initialization_state text NOT NULL CHECK (initialization_state IN ('fresh_pending','legacy_pending','provisioned')),
 initial_owner_id uuid REFERENCES auth_users(user_id),
 provisioned_at timestamptz,
 CHECK ((initialization_state='provisioned' AND initial_owner_id IS NOT NULL AND provisioned_at IS NOT NULL)
 OR (initialization_state <> 'provisioned' AND initial_owner_id IS NULL AND provisioned_at IS NULL))
);
INSERT INTO auth_settings (id,initialization_state)
 SELECT 1, CASE WHEN EXISTS (SELECT 1 FROM signer_identity) THEN 'legacy_pending' ELSE 'fresh_pending' END;
CREATE TABLE auth_sessions (
 session_id uuid PRIMARY KEY,
 token_verifier bytea NOT NULL UNIQUE CHECK (octet_length(token_verifier)=32),
 user_id uuid NOT NULL REFERENCES auth_users(user_id),
 flow text NOT NULL CHECK (flow IN ('activation_required','totp_required','totp_setup_required','authenticated')),
 credentials_version bigint NOT NULL CHECK (credentials_version > 0),
 created_at timestamptz NOT NULL,
 expires_at timestamptz NOT NULL CHECK (expires_at > created_at),
 idle_expires_at timestamptz NOT NULL CHECK (idle_expires_at > created_at AND idle_expires_at <= expires_at),
 UNIQUE(session_id,user_id)
);
CREATE INDEX auth_sessions_user ON auth_sessions(user_id);
CREATE INDEX auth_sessions_expiry ON auth_sessions(expires_at);
CREATE INDEX auth_sessions_idle_expiry ON auth_sessions(idle_expires_at);
CREATE TABLE auth_totp (
 generation_id uuid PRIMARY KEY,
 user_id uuid NOT NULL REFERENCES auth_users(user_id),
 session_id uuid,
 kind text NOT NULL CHECK (kind IN ('active','draft')),
 ciphertext bytea NOT NULL CHECK (octet_length(ciphertext) > 0),
 expires_at timestamptz,
 last_accepted_step bigint,
 FOREIGN KEY(session_id,user_id) REFERENCES auth_sessions(session_id,user_id) ON DELETE CASCADE,
 CHECK ((kind='active' AND session_id IS NULL AND expires_at IS NULL AND last_accepted_step IS NOT NULL)
 OR (kind='draft' AND session_id IS NOT NULL AND expires_at IS NOT NULL AND last_accepted_step IS NULL))
);
CREATE UNIQUE INDEX auth_totp_active ON auth_totp(user_id) WHERE kind='active';
CREATE UNIQUE INDEX auth_totp_draft ON auth_totp(session_id) WHERE kind='draft';
CREATE INDEX auth_totp_expiry ON auth_totp(expires_at) WHERE kind='draft';
GRANT SELECT, UPDATE ON auth_settings TO vks_signer_api;
GRANT SELECT, INSERT, UPDATE ON auth_users TO vks_signer_api;
GRANT SELECT, INSERT, UPDATE, DELETE ON auth_sessions, auth_totp TO vks_signer_api;
