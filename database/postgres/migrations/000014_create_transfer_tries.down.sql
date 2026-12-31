SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

DROP TABLE public.transfer_self_test_counts;
DROP TABLE public.transfer_self_tests;
DROP TABLE public.own_public_shares;
DROP TABLE public.restored_shares;
DROP TABLE public.transfer_tries;
