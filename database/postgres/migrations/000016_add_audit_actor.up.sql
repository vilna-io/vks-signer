SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '60s';

ALTER TABLE audit_events
 ADD COLUMN actor_kind text NOT NULL DEFAULT 'historical_unknown',
 ADD COLUMN actor_user_id uuid REFERENCES auth_users(user_id),
 ADD COLUMN actor_login_snapshot text,
 ADD CONSTRAINT audit_events_actor_shape CHECK (
   (actor_kind = 'human' AND actor_user_id IS NOT NULL AND actor_login_snapshot IS NOT NULL AND actor_login_snapshot <> '')
   OR (actor_kind IN ('system', 'historical_unknown') AND actor_user_id IS NULL AND actor_login_snapshot IS NULL)
 );
