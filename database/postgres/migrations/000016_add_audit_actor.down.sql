-- Irreversible data loss: the actor kind, user and login snapshot of every audit event are dropped. Recover by rolling forward with a new migration.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM public.audit_events WHERE actor_kind <> 'historical_unknown') THEN
        RAISE EXCEPTION 'audit events with a recorded actor prevent downgrade';
    END IF;
END;
$$;

ALTER TABLE audit_events
 DROP CONSTRAINT audit_events_actor_shape,
 DROP COLUMN actor_login_snapshot,
 DROP COLUMN actor_user_id,
 DROP COLUMN actor_kind;
