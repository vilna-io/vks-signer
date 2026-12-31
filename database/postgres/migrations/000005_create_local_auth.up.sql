SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- The local users of the management API: the one owner and the operators,
-- each with a login, a state and a password hash. A deleted operator keeps
-- its row, without a password, so that audit events can still name it.
CREATE TABLE public.auth_users (
    user_id uuid NOT NULL,
    login text NOT NULL,
    normalized_login text GENERATED ALWAYS AS (lower((login COLLATE "C"))) STORED,
    role text NOT NULL,
    state text NOT NULL,
    password_phc text,
    temporary_expires_at timestamp with time zone,
    credentials_version bigint NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    CONSTRAINT auth_users_login_check CHECK (((login COLLATE "C") ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$'::text)),
    CONSTRAINT auth_users_role_check CHECK ((role = ANY (ARRAY['owner'::text, 'operator'::text]))),
    CONSTRAINT auth_users_state_check CHECK ((state = ANY (ARRAY['pending'::text, 'active'::text, 'deleted'::text]))),
    CONSTRAINT auth_users_credentials_version_check CHECK ((credentials_version > 0)),
    CONSTRAINT auth_users_updated_after_created_check CHECK ((updated_at >= created_at)),
    CONSTRAINT auth_users_state_shape_check CHECK ((((state = 'pending'::text) AND (password_phc IS NOT NULL) AND (temporary_expires_at IS NOT NULL) AND (temporary_expires_at > created_at)) OR ((state = 'active'::text) AND (password_phc IS NOT NULL) AND (temporary_expires_at IS NULL)) OR ((state = 'deleted'::text) AND (role = 'operator'::text) AND (password_phc IS NULL) AND (temporary_expires_at IS NULL)))),
    CONSTRAINT auth_users_password_phc_check CHECK (((password_phc IS NULL) OR ((octet_length(password_phc) >= 1) AND (octet_length(password_phc) <= 512))))
);

ALTER TABLE ONLY public.auth_users
    ADD CONSTRAINT auth_users_pkey PRIMARY KEY (user_id);

-- auth_users_created and auth_users_display_login serve the user list in its
-- two orders; auth_users_login serves the sign-in lookup by normalized login
-- and keeps live logins unique; auth_users_owner allows one owner.
CREATE INDEX auth_users_created ON public.auth_users USING btree (created_at, user_id);

CREATE INDEX auth_users_display_login ON public.auth_users USING btree (login, user_id);

CREATE UNIQUE INDEX auth_users_login ON public.auth_users USING btree (normalized_login) WHERE (state <> 'deleted'::text);

CREATE UNIQUE INDEX auth_users_owner ON public.auth_users USING btree (role) WHERE (role = 'owner'::text);

-- Only the API has privileges on local authentication.
GRANT SELECT,INSERT,UPDATE ON TABLE public.auth_users TO vks_signer_api;

-- The local authentication settings, one row: the TOTP policy with its
-- version, and whether the initial owner was provisioned.
CREATE TABLE public.auth_settings (
    id smallint NOT NULL,
    totp_policy text NOT NULL,
    policy_version bigint NOT NULL,
    initialization_state text NOT NULL,
    initial_owner_id uuid,
    provisioned_at timestamp with time zone,
    CONSTRAINT auth_settings_id_check CHECK ((id = 1)),
    CONSTRAINT auth_settings_totp_policy_check CHECK ((totp_policy = ANY (ARRAY['disabled'::text, 'optional'::text, 'required'::text]))),
    CONSTRAINT auth_settings_policy_version_check CHECK ((policy_version > 0)),
    CONSTRAINT auth_settings_initialization_state_check CHECK ((initialization_state = ANY (ARRAY['fresh_pending'::text, 'provisioned'::text]))),
    CONSTRAINT auth_settings_initialization_shape_check CHECK ((((initialization_state = 'provisioned'::text) AND (initial_owner_id IS NOT NULL) AND (provisioned_at IS NOT NULL)) OR ((initialization_state <> 'provisioned'::text) AND (initial_owner_id IS NULL) AND (provisioned_at IS NULL))))
);

ALTER TABLE ONLY public.auth_settings
    ADD CONSTRAINT auth_settings_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.auth_settings
    ADD CONSTRAINT auth_settings_initial_owner_id_fkey FOREIGN KEY (initial_owner_id) REFERENCES public.auth_users(user_id);

-- The one row every installation starts from: the initial owner is still to
-- be provisioned.
INSERT INTO public.auth_settings (id, totp_policy, policy_version, initialization_state)
    VALUES (1, 'optional', 1, 'fresh_pending');

GRANT SELECT,UPDATE ON TABLE public.auth_settings TO vks_signer_api;

-- The sessions of the management API, found by the verifier of their token,
-- each bound to the user's credentials version and ending at the earlier of
-- its absolute and idle expiry.
CREATE TABLE public.auth_sessions (
    session_id uuid NOT NULL,
    token_verifier bytea NOT NULL,
    user_id uuid NOT NULL,
    flow text NOT NULL,
    credentials_version bigint NOT NULL,
    created_at timestamp with time zone NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    idle_expires_at timestamp with time zone NOT NULL,
    CONSTRAINT auth_sessions_token_verifier_check CHECK ((octet_length(token_verifier) = 32)),
    CONSTRAINT auth_sessions_flow_check CHECK ((flow = ANY (ARRAY['activation_required'::text, 'totp_required'::text, 'totp_setup_required'::text, 'authenticated'::text]))),
    CONSTRAINT auth_sessions_credentials_version_check CHECK ((credentials_version > 0)),
    CONSTRAINT auth_sessions_expiry_window_check CHECK ((expires_at > created_at)),
    CONSTRAINT auth_sessions_idle_window_check CHECK (((idle_expires_at > created_at) AND (idle_expires_at <= expires_at)))
);

ALTER TABLE ONLY public.auth_sessions
    ADD CONSTRAINT auth_sessions_pkey PRIMARY KEY (session_id);

ALTER TABLE ONLY public.auth_sessions
    ADD CONSTRAINT auth_sessions_session_id_user_id_key UNIQUE (session_id, user_id);

ALTER TABLE ONLY public.auth_sessions
    ADD CONSTRAINT auth_sessions_token_verifier_key UNIQUE (token_verifier);

ALTER TABLE ONLY public.auth_sessions
    ADD CONSTRAINT auth_sessions_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.auth_users(user_id);

-- auth_sessions_user serves the deletion of a user's sessions;
-- auth_sessions_expiry and auth_sessions_idle_expiry serve the cleanup of
-- ended sessions.
CREATE INDEX auth_sessions_expiry ON public.auth_sessions USING btree (expires_at);

CREATE INDEX auth_sessions_idle_expiry ON public.auth_sessions USING btree (idle_expires_at);

CREATE INDEX auth_sessions_user ON public.auth_sessions USING btree (user_id);

GRANT SELECT,INSERT,DELETE,UPDATE ON TABLE public.auth_sessions TO vks_signer_api;

-- TOTP secrets, encrypted: at most one active secret per user, and at most one
-- draft per session while a user sets one up.
CREATE TABLE public.auth_totp (
    generation_id uuid NOT NULL,
    user_id uuid NOT NULL,
    session_id uuid,
    kind text NOT NULL,
    ciphertext bytea NOT NULL,
    expires_at timestamp with time zone,
    last_accepted_step bigint,
    CONSTRAINT auth_totp_kind_check CHECK ((kind = ANY (ARRAY['active'::text, 'draft'::text]))),
    CONSTRAINT auth_totp_ciphertext_check CHECK ((octet_length(ciphertext) > 0)),
    CONSTRAINT auth_totp_kind_shape_check CHECK ((((kind = 'active'::text) AND (session_id IS NULL) AND (expires_at IS NULL) AND (last_accepted_step IS NOT NULL)) OR ((kind = 'draft'::text) AND (session_id IS NOT NULL) AND (expires_at IS NOT NULL) AND (last_accepted_step IS NULL))))
);

ALTER TABLE ONLY public.auth_totp
    ADD CONSTRAINT auth_totp_pkey PRIMARY KEY (generation_id);

ALTER TABLE ONLY public.auth_totp
    ADD CONSTRAINT auth_totp_session_id_user_id_fkey FOREIGN KEY (session_id, user_id) REFERENCES public.auth_sessions(session_id, user_id) ON DELETE CASCADE;

ALTER TABLE ONLY public.auth_totp
    ADD CONSTRAINT auth_totp_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.auth_users(user_id);

-- auth_totp_active and auth_totp_draft serve the lookups of a user's active
-- secret and of a session's draft and keep each unique; auth_totp_expiry
-- serves the cleanup of expired drafts.
CREATE UNIQUE INDEX auth_totp_active ON public.auth_totp USING btree (user_id) WHERE (kind = 'active'::text);

CREATE UNIQUE INDEX auth_totp_draft ON public.auth_totp USING btree (session_id) WHERE (kind = 'draft'::text);

CREATE INDEX auth_totp_expiry ON public.auth_totp USING btree (expires_at) WHERE (kind = 'draft'::text);

GRANT SELECT,INSERT,DELETE,UPDATE ON TABLE public.auth_totp TO vks_signer_api;
