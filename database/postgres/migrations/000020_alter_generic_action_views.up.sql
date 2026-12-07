SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

ALTER TABLE public.transactions DROP CONSTRAINT transactions_kind_check;
ALTER TABLE public.transactions ADD CONSTRAINT transactions_kind_check CHECK (
    octet_length(kind) > 0 AND octet_length(kind) <= 64
    AND (kind = ANY (ARRAY['transfer', 'erc20_transfer', 'erc20_approve', 'delegation', 'sponsor_envelope', 'sponsor_delegation', 'trc20_transfer', 'account_create', 'stake', 'delegate_resource', 'undelegate_resource', 'unstake', 'withdraw_unstaked', 'contract_call', 'transaction'])
         OR (state = 'failed' AND failure_code = 'INTENT_INVALID'))
);

-- Bitcoin projections use only the canonical nested action. Incompatible history
-- refuses this clean cutover; it is not rewritten or silently discarded.
ALTER TABLE public.transactions DROP CONSTRAINT transactions_view_vsize_check;
ALTER TABLE public.transactions ADD CONSTRAINT transactions_view_vsize_check CHECK (
    view->'body'->>'family' IS DISTINCT FROM 'bitcoin'
    OR (jsonb_typeof(view->'body'->'action') = 'object'
        AND (view->'body'->'action') ? 'vsize') IS TRUE
);

-- Old Tron projections omit signed reference fields required by the current API.
-- Refuse incompatible history atomically; a clean cutover never invents headers.
ALTER TABLE public.transactions ADD CONSTRAINT transactions_view_tron_reference_check CHECK (
    view->'body'->>'family' IS DISTINCT FROM 'tron'
    OR ((view->'body') ?& ARRAY[
        'ref_block_bytes', 'ref_block_hash', 'timestamp_unix_ms', 'expiration_unix_ms'
    ]) IS TRUE
);
