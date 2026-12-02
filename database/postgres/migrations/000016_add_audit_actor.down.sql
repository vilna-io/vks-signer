ALTER TABLE audit_events
 DROP CONSTRAINT audit_events_actor_shape,
 DROP COLUMN actor_login_snapshot,
 DROP COLUMN actor_user_id,
 DROP COLUMN actor_kind;
