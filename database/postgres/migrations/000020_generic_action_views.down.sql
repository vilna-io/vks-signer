SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

ALTER TABLE public.transactions DROP CONSTRAINT transactions_view_tron_reference_check;

-- Restoring old guards refuses incompatible rows without rewriting or deleting.
ALTER TABLE public.transactions DROP CONSTRAINT transactions_kind_check;
ALTER TABLE public.transactions ADD CONSTRAINT transactions_kind_check CHECK (
    octet_length(kind) > 0 AND octet_length(kind) <= 64
    AND (kind = ANY (ARRAY['transfer', 'erc20_transfer', 'erc20_approve', 'delegation', 'sponsor_envelope', 'sponsor_delegation', 'trc20_transfer', 'account_create', 'stake', 'delegate_resource', 'undelegate_resource', 'unstake', 'withdraw_unstaked'])
         OR (state = 'failed' AND failure_code = 'INTENT_INVALID'))
);

ALTER TABLE public.transactions DROP CONSTRAINT transactions_view_vsize_check;
ALTER TABLE public.transactions ADD CONSTRAINT transactions_view_vsize_check CHECK (
    view->'body'->>'family' IS DISTINCT FROM 'bitcoin'
    OR (view->'body') ? 'vsize'
);
