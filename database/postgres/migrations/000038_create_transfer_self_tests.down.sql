SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- Plain drops. Self-tests are disposable: a hub mints another; the counts
-- start again, which needs an operator's downgrade. The grants go with the
-- tables.
DROP TABLE public.transfer_self_test_counts;
DROP TABLE public.transfer_self_tests;
