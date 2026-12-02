SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

CREATE TABLE public.settings (
    singleton boolean NOT NULL,
    name text NOT NULL,
    hub_name text DEFAULT ''::text NOT NULL,
    hub_name_status text DEFAULT 'unknown'::text NOT NULL,
    max_accounts integer DEFAULT 1000 NOT NULL,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    CONSTRAINT settings_hub_name_status_check CHECK ((hub_name_status = ANY (ARRAY['unknown'::text, 'accepted'::text, 'conflict'::text]))),
    CONSTRAINT settings_max_accounts_check CHECK (((max_accounts >= 1) AND (max_accounts <= 100000))),
    CONSTRAINT settings_name_length_check CHECK (((char_length(name) >= 1) AND (char_length(name) <= 64))),
    CONSTRAINT settings_singleton_check CHECK (singleton)
);

COMMENT ON TABLE public.settings IS 'Singleton manager-owned settings: the display name announced in SignerHello, what the Hub last answered about it, and the account admission limit';

ALTER TABLE ONLY public.settings
    ADD CONSTRAINT settings_singleton_key UNIQUE (singleton);

GRANT SELECT ON TABLE public.settings TO vks_signer_api;
GRANT SELECT ON TABLE public.settings TO vks_signer_signer;

GRANT INSERT(singleton) ON TABLE public.settings TO vks_signer_api;

GRANT INSERT(name),UPDATE(name) ON TABLE public.settings TO vks_signer_api;

GRANT UPDATE(hub_name) ON TABLE public.settings TO vks_signer_signer;

GRANT UPDATE(hub_name_status) ON TABLE public.settings TO vks_signer_signer;

GRANT INSERT(max_accounts),UPDATE(max_accounts) ON TABLE public.settings TO vks_signer_api;

GRANT INSERT(created_at) ON TABLE public.settings TO vks_signer_api;

GRANT INSERT(updated_at),UPDATE(updated_at) ON TABLE public.settings TO vks_signer_api;
GRANT UPDATE(updated_at) ON TABLE public.settings TO vks_signer_signer;
