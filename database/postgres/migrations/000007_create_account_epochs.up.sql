SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

CREATE TABLE public.account_epochs (
    account_id uuid NOT NULL,
    key_epoch bigint NOT NULL,
    state text NOT NULL,
    failure_code text,
    failure_detail text,
    created_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    CONSTRAINT account_epochs_failure_shape_check CHECK ((((state = ANY (ARRAY['failed'::text, 'quarantined'::text])) AND (failure_code IS NOT NULL)) OR ((state <> ALL (ARRAY['failed'::text, 'quarantined'::text])) AND (failure_code IS NULL) AND (failure_detail IS NULL)))),
    CONSTRAINT account_epochs_key_epoch_check CHECK ((key_epoch >= 0)),
    CONSTRAINT account_epochs_state_check CHECK ((state = ANY (ARRAY['preparing'::text, 'material_pending'::text, 'attested'::text, 'self_tested'::text, 'active'::text, 'retired'::text, 'failed'::text, 'quarantined'::text])))
);

ALTER TABLE ONLY public.account_epochs
    ADD CONSTRAINT account_epochs_pkey PRIMARY KEY (account_id, key_epoch);

CREATE INDEX account_epochs_account_fkey_idx ON public.account_epochs USING btree (account_id);

COMMENT ON INDEX public.account_epochs_account_fkey_idx IS 'Supports account-referenced epoch lookups and parent-row maintenance.';

CREATE UNIQUE INDEX account_epochs_one_active_per_account_key ON public.account_epochs USING btree (account_id) WHERE (state = 'active'::text);

COMMENT ON INDEX public.account_epochs_one_active_per_account_key IS 'Enforces at most one active protocol epoch for an account.';

ALTER TABLE ONLY public.account_epochs
    ADD CONSTRAINT account_epochs_account_fkey FOREIGN KEY (account_id) REFERENCES public.accounts(account_id) ON DELETE RESTRICT;

GRANT SELECT ON TABLE public.account_epochs TO vks_signer_api;
GRANT SELECT,INSERT ON TABLE public.account_epochs TO vks_signer_signer;

GRANT UPDATE(state) ON TABLE public.account_epochs TO vks_signer_signer;

GRANT UPDATE(failure_code) ON TABLE public.account_epochs TO vks_signer_signer;

GRANT UPDATE(failure_detail) ON TABLE public.account_epochs TO vks_signer_signer;

GRANT UPDATE(updated_at) ON TABLE public.account_epochs TO vks_signer_signer;
