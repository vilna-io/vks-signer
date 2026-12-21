SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- lint:safe-down hub_support holds only what the worker observes and records again: the next handshake writes the announcement and the answer, and the next policy fetch writes the policy. Until that fetch the "never older" rule starts from no stored policy, which is the state of a fresh installation.
DROP TABLE public.hub_support;
