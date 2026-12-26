SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- A plain drop: a cache of what the node reads from its own share again when
-- it needs it. The grants go with the table.
DROP TABLE public.own_public_shares;
