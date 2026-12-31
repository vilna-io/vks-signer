SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- The settings singleton, written by both processes through their own
-- columns. The API inserts the row on the first name it is given, naming only
-- the columns it holds INSERT on; the Hub-owned half of a fresh row and its
-- account limit come from the defaults below, so that role never writes the
-- Hub's half.
CREATE TABLE public.settings (
    singleton boolean NOT NULL,
    name text NOT NULL,
    -- lint:default-ok SettingsUpsertName names only the API role's columns, which exclude this one
    hub_name text DEFAULT ''::text NOT NULL,
    -- lint:default-ok SettingsUpsertName names only the API role's columns, which exclude this one
    hub_name_status text DEFAULT 'unknown'::text NOT NULL,
    -- lint:default-ok SettingsUpsertName does not name it: a fresh row starts at the default limit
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

-- The API owns the name and the account limit; the signer process records
-- what the Hub answered about the name.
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
