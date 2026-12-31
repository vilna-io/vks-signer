SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- The node's three window counts of one account: the change-of-access runs
-- it admitted, the self-tests it adopted and the acceptances it signed, each
-- with the end of its window. A count whose window ended counts as none, and
-- the next take starts it again at one with a new end; a count that goes on
-- keeps its end. A row is taken only after a judgement that needs a
-- certificate the node holds of the account, so the table holds at most one
-- row per account the node holds. There is no reference to accounts: a new
-- holder counts before it holds an account row.
CREATE TABLE public.account_counts (
    account_id uuid NOT NULL,
    runs integer NOT NULL,
    runs_expire_at timestamp with time zone NOT NULL,
    self_tests integer NOT NULL,
    self_tests_expire_at timestamp with time zone NOT NULL,
    acceptances integer NOT NULL,
    acceptances_expire_at timestamp with time zone NOT NULL,
    updated_at timestamp with time zone NOT NULL,
    CONSTRAINT account_counts_runs_check CHECK (((runs >= 0) AND (runs <= 32))),
    CONSTRAINT account_counts_self_tests_check CHECK (((self_tests >= 0) AND (self_tests <= 320))),
    CONSTRAINT account_counts_acceptances_check CHECK (((acceptances >= 0) AND (acceptances <= 16)))
);

ALTER TABLE ONLY public.account_counts
    ADD CONSTRAINT account_counts_pkey PRIMARY KEY (account_id);

-- The signer process takes and reads the counts; it never deletes one. The
-- API role has no grant on the table.
GRANT SELECT,INSERT ON TABLE public.account_counts TO vks_signer_signer;
GRANT UPDATE(runs) ON TABLE public.account_counts TO vks_signer_signer;
GRANT UPDATE(runs_expire_at) ON TABLE public.account_counts TO vks_signer_signer;
GRANT UPDATE(self_tests) ON TABLE public.account_counts TO vks_signer_signer;
GRANT UPDATE(self_tests_expire_at) ON TABLE public.account_counts TO vks_signer_signer;
GRANT UPDATE(acceptances) ON TABLE public.account_counts TO vks_signer_signer;
GRANT UPDATE(acceptances_expire_at) ON TABLE public.account_counts TO vks_signer_signer;
GRANT UPDATE(updated_at) ON TABLE public.account_counts TO vks_signer_signer;
