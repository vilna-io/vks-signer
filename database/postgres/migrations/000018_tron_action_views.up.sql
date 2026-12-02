SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- Writers must be stopped for the coordinated release. The lock also makes
-- validation and conversion one atomic operation if a writer is still present.
LOCK TABLE public.transactions IN SHARE ROW EXCLUSIVE MODE;

DO $$
DECLARE
    r record;
    b jsonb;
BEGIN
    FOR r IN SELECT chain_gid, kind, state, failure_code, decision, view FROM public.transactions
        WHERE chain_gid LIKE 'tron:%' OR view->'body'->>'family' = 'tron'
           OR view->>'kind' IN ('trc20_transfer','account_create','stake','delegate_resource',
                       'undelegate_resource','unstake','withdraw_unstaked')
           OR kind IN ('trc20_transfer','account_create','stake','delegate_resource',
                       'undelegate_resource','unstake','withdraw_unstaked')
    LOOP
        b := r.view->'body';
        -- Only the existing ingress-refusal envelope may have no body.
        IF r.state = 'failed'
           AND r.failure_code = 'INTENT_INVALID' AND r.decision IS NULL
           AND jsonb_typeof(r.view) = 'object' AND b = 'null'::jsonb
           AND r.view->>'kind' = '' AND r.view->>'form' = ''
           AND r.view->'digests' = 'null'::jsonb THEN
            CONTINUE;
        END IF;
        IF (r.chain_gid LIKE 'tron:%' AND r.kind = 'transfer'
            AND jsonb_typeof(r.view) = 'object'
            AND r.view->>'kind' = 'transfer' AND r.view->>'form' = 'transaction'
            AND jsonb_typeof(b) = 'object' AND b->>'family' = 'tron') IS DISTINCT FROM TRUE THEN
            RAISE EXCEPTION 'unexpected Tron transaction envelope; migration refused';
        END IF;
        IF (b ?& ARRAY['family','to','amount','fee_limit','expiration_unix_ms','network'] AND b - ARRAY['family','to','amount','fee_limit','expiration_unix_ms','network'] = '{}'::jsonb
            AND jsonb_typeof(b->'family') = 'string'
            AND jsonb_typeof(b->'network') = 'string' AND length(b->>'network') > 0
            AND jsonb_typeof(b->'expiration_unix_ms') = 'number'
            AND b->>'expiration_unix_ms' ~ '^[0-9]+$') IS DISTINCT FROM TRUE THEN
            RAISE EXCEPTION 'unexpected Tron body shape; migration refused';
        END IF;
        IF (b->>'expiration_unix_ms')::numeric < 0
           OR (b->>'expiration_unix_ms')::numeric > 9007199254740991 THEN
            RAISE EXCEPTION 'invalid Tron expiration; migration refused';
        END IF;
        IF (jsonb_typeof(b->'to') = 'string' AND length(b->>'to') > 0
            AND jsonb_typeof(b->'amount') = 'string'
            AND b->>'amount' ~ '^[0-9]+$'
            AND jsonb_typeof(b->'fee_limit') = 'string'
            AND b->>'fee_limit' ~ '^[0-9]+$') IS DISTINCT FROM TRUE THEN
            RAISE EXCEPTION 'invalid Tron transfer fields; migration refused';
        END IF;
    END LOOP;
END;
$$;

UPDATE public.transactions
SET view = jsonb_set(view, '{body}', jsonb_build_object('family',view->'body'->'family', 'network',view->'body'->'network', 'expiration_unix_ms',view->'body'->'expiration_unix_ms', 'action',jsonb_build_object('kind','transfer','to',view->'body'->'to','amount',view->'body'->'amount','fee_limit',view->'body'->'fee_limit')), false)
WHERE chain_gid LIKE 'tron:%' AND view->'body'->>'family' = 'tron';

ALTER TABLE public.transactions DROP CONSTRAINT transactions_kind_check;
ALTER TABLE public.transactions ADD CONSTRAINT transactions_kind_check CHECK (
    octet_length(kind) > 0 AND octet_length(kind) <= 64
    AND (kind = ANY (ARRAY['transfer', 'erc20_transfer', 'erc20_approve', 'delegation', 'sponsor_envelope', 'sponsor_delegation', 'trc20_transfer', 'account_create', 'stake', 'delegate_resource', 'undelegate_resource', 'unstake', 'withdraw_unstaked'])
         OR (state = 'failed' AND failure_code = 'INTENT_INVALID'))
);
