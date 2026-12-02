SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

-- Stop writers for the coordinated release. Lock both sources of live signing
-- state so validation and projection conversion cannot race a ceremony adoption.
LOCK TABLE public.ceremony_attempts, public.transactions IN SHARE ROW EXCLUSIVE MODE;

DO $$
DECLARE
    r record;
    b jsonb;
    a jsonb;
    e jsonb;
    p jsonb;
    c jsonb;
    f text;
BEGIN
    IF EXISTS (SELECT 1 FROM public.ceremony_attempts WHERE kind = 'signing' AND state IN ('pending','running'))
       OR EXISTS (SELECT 1 FROM public.transactions WHERE state = 'signing') THEN
        RAISE EXCEPTION 'active signing ceremony; sponsor projection migration refused';
    END IF;
    FOR r IN SELECT chain_gid, kind, state, failure_code, decision, view FROM public.transactions
        WHERE chain_gid LIKE 'eip155:%' OR kind = 'sponsor_envelope'
           OR view->>'kind' = 'sponsor_envelope'
           OR view->'body'->>'family' = 'evm'
           OR view->'body'->'action'->>'kind' = 'sponsor_envelope'
           OR view->'body'->'action'->'event' ? 'inner'
    LOOP
        b := r.view->'body';
        IF r.state = 'failed' AND r.failure_code = 'INTENT_INVALID' AND r.decision IS NULL
           AND jsonb_typeof(r.view) = 'object' AND b = 'null'::jsonb
           AND r.view->>'kind' = '' AND r.view->>'form' = ''
           AND r.view->'digests' = 'null'::jsonb THEN
            CONTINUE;
        END IF;
        a := b->'action';
        IF (r.chain_gid LIKE 'eip155:%'
            AND jsonb_typeof(r.view) = 'object' AND jsonb_typeof(b) = 'object'
            AND b->>'family' = 'evm' AND jsonb_typeof(a) = 'object'
            AND r.kind = r.view->>'kind' AND r.kind = a->>'kind'
            AND r.kind IN ('transfer','erc20_transfer','erc20_approve','delegation','sponsor_envelope','sponsor_delegation')) IS DISTINCT FROM TRUE THEN
            RAISE EXCEPTION 'inconsistent EVM transaction envelope; sponsor projection migration refused';
        END IF;
        IF r.kind <> 'sponsor_envelope' THEN
            IF a->'event' ? 'inner' THEN
                RAISE EXCEPTION 'unexpected sponsor business projection; migration refused';
            END IF;
            CONTINUE;
        END IF;
        e := a->'event';
        IF (r.view->>'form' = 'transaction'
            AND jsonb_typeof(r.view->'digests') = 'array'
            AND a ?& ARRAY['kind','chain_id','payment','event','built']
            AND jsonb_typeof(a->'chain_id') = 'string' AND a->>'chain_id' ~ '^[0-9]+$'
            AND r.chain_gid = 'eip155:' || (a->>'chain_id')
            AND jsonb_typeof(a->'payment') = 'object' AND a->'payment'->>'mode' = 'self'
            AND jsonb_typeof(a->'built') = 'object'
            AND a->'built' ?& ARRAY['type','to','value','calldata','nonce','gas_limit','max_fee_per_gas','max_priority_fee_per_gas','authorization_list']
            AND a->'built'->'type' IN ('2'::jsonb,'4'::jsonb)
            AND jsonb_typeof(a->'built'->'authorization_list') = 'array'
            AND lower(a->'built'->>'to') = lower(e->>'to')
            AND a->'built'->>'value' = '0'
            AND jsonb_typeof(a->'built'->'calldata') = 'string'
            AND a->'built'->>'calldata' ~ '^0x([0-9a-fA-F]{2})*$'
            AND jsonb_typeof(e) = 'object' AND e ?& ARRAY['to','authorization','inner']
            AND jsonb_typeof(e->'to') = 'string' AND e->>'to' ~ '^0x[0-9a-fA-F]{40}$'
            AND (e->'authorization' = 'null'::jsonb OR jsonb_typeof(e->'authorization') = 'object')
            AND jsonb_typeof(e->'inner') = 'object'
            AND e->'inner' ?& ARRAY['kind','chain_id','payment','event','built']
            AND e->'inner'->>'kind' IN ('transfer','erc20_transfer','erc20_approve')
            AND e->'inner'->'chain_id' = a->'chain_id'
            AND jsonb_typeof(e->'inner'->'payment') = 'object'
            AND e->'inner'->'payment'->>'mode' = 'sponsored'
            AND jsonb_typeof(e->'inner'->'event') = 'object'
            AND e->'inner'->'built' = 'null'::jsonb) IS DISTINCT FROM TRUE THEN
            RAISE EXCEPTION 'malformed sponsor projection; migration refused';
        END IF;
        -- EVM transaction plans persist exactly one 32-byte digest, encoded by
        -- Go's JSON byte-slice codec as padded standard base64.
        IF (jsonb_array_length(r.view->'digests') = 1
            AND jsonb_typeof(r.view->'digests'->0) = 'string'
            AND r.view->'digests'->>0 ~ '^[A-Za-z0-9+/]{43}=$') IS DISTINCT FROM TRUE THEN
            RAISE EXCEPTION 'malformed sponsor digest; migration refused';
        END IF;
        -- Validate the old nested projection before removing it. Missing/null
        -- fields must not be mistaken for an already converted business view.
        p := e->'inner'->'payment';
        c := e->'inner'->'event';
        IF (p ?& ARRAY['mode','sponsor','delegate_nonce','authorization']
            AND jsonb_typeof(p->'sponsor') = 'string'
            AND p->>'sponsor' ~ '^0x[0-9a-fA-F]{40}$'
            AND jsonb_typeof(p->'delegate_nonce') = 'string'
            AND p->>'delegate_nonce' ~ '^[0-9]+$'
            AND (p->'authorization' = 'null'::jsonb OR jsonb_typeof(p->'authorization') = 'object')) IS DISTINCT FROM TRUE THEN
            RAISE EXCEPTION 'malformed carried payment; migration refused';
        END IF;
        IF e->'authorization' = 'null'::jsonb THEN
            IF (p->'authorization' = 'null'::jsonb
                AND a->'built'->'type' = '2'::jsonb
                AND a->'built'->'authorization_list' = '[]'::jsonb) IS DISTINCT FROM TRUE THEN
                RAISE EXCEPTION 'inconsistent absent authorization; migration refused';
            END IF;
        ELSE
            c := e->'authorization';
            IF (c ?& ARRAY['chain_id','delegate','nonce','y_parity','r','s']
                AND c->'chain_id' = a->'chain_id'
                AND jsonb_typeof(c->'delegate') = 'string' AND c->>'delegate' ~ '^0x[0-9a-fA-F]{40}$'
                AND jsonb_typeof(c->'nonce') = 'string' AND c->>'nonce' ~ '^[0-9]+$'
                AND c->'y_parity' IN ('0'::jsonb,'1'::jsonb)
                AND jsonb_typeof(c->'r') = 'string' AND c->>'r' ~ '^0x[0-9a-fA-F]{64}$'
                AND jsonb_typeof(c->'s') = 'string' AND c->>'s' ~ '^0x[0-9a-fA-F]{64}$'
                AND jsonb_typeof(p->'authorization') = 'object'
                AND p->'authorization'->'delegate' = c->'delegate'
                AND p->'authorization'->'account_nonce' = c->'nonce'
                AND a->'built'->'type' = '4'::jsonb
                AND a->'built'->'authorization_list' = jsonb_build_array(c)) IS DISTINCT FROM TRUE THEN
                RAISE EXCEPTION 'inconsistent sponsor authorization; migration refused';
            END IF;
            c := e->'inner'->'event';
        END IF;
        FOREACH f IN ARRAY ARRAY['nonce','gas_limit','max_fee_per_gas','max_priority_fee_per_gas'] LOOP
            IF (jsonb_typeof(a->'payment'->f) = 'string'
                AND a->'payment'->>f ~ '^[0-9]+$'
                AND a->'payment'->f = a->'built'->f) IS DISTINCT FROM TRUE THEN
                RAISE EXCEPTION 'inconsistent sponsor gas projection; migration refused';
            END IF;
        END LOOP;
        IF e->'inner'->>'kind' = 'transfer' THEN
            IF (jsonb_typeof(c->'to') = 'string' AND c->>'to' ~ '^0x[0-9a-fA-F]{40}$'
                AND jsonb_typeof(c->'value') = 'string' AND c->>'value' ~ '^[0-9]+$') IS DISTINCT FROM TRUE THEN
                RAISE EXCEPTION 'malformed carried transfer; migration refused';
            END IF;
        ELSE
            f := CASE WHEN e->'inner'->>'kind' = 'erc20_transfer' THEN 'to' ELSE 'spender' END;
            IF (jsonb_typeof(c->'token') = 'string' AND c->>'token' ~ '^0x[0-9a-fA-F]{40}$'
                AND jsonb_typeof(c->f) = 'string' AND c->>f ~ '^0x[0-9a-fA-F]{40}$'
                AND jsonb_typeof(c->'amount') = 'string' AND c->>'amount' ~ '^[0-9]+$') IS DISTINCT FROM TRUE THEN
                RAISE EXCEPTION 'malformed carried token action; migration refused';
            END IF;
        END IF;
    END LOOP;
END;
$$;

UPDATE public.transactions
SET view = view #- '{body,action,event,inner}'
WHERE chain_gid LIKE 'eip155:%' AND kind = 'sponsor_envelope'
  AND view->'body'->'action'->'event' ? 'inner';
