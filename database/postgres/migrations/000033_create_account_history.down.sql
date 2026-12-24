SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- A plain drop: a hub resends every certificate it holds; nothing here exists
-- only on this node. The grants go with the table.
DROP TABLE public.account_history;
