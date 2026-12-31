-- Local-auth operational script v1, for a schema migrated through 000015 or later.
-- Run with both processes stopped.
\set ON_ERROR_STOP on
\set ECHO none
\set ECHO_HIDDEN off
\set HISTFILE /dev/null
\set VERBOSITY terse
BEGIN;
DO $guard$
BEGIN
 IF NOT EXISTS (SELECT 1 FROM schema_migrations WHERE version >= 15 AND NOT dirty) THEN
  RAISE EXCEPTION 'local-auth schema migration is missing or dirty';
 END IF;
END
$guard$;
CREATE TEMP TABLE auth_recovery_input(phc text, expires_at timestamptz) ON COMMIT DROP;
\copy auth_recovery_input FROM pstdin
DO $input$
DECLARE value auth_recovery_input; salt bytea; digest bytea;
BEGIN
 IF (SELECT count(*) FROM auth_recovery_input) <> 1 THEN
  RAISE EXCEPTION 'exactly one recovery input row is required';
 END IF;
 SELECT * INTO STRICT value FROM auth_recovery_input;
 IF value.phc IS NULL OR octet_length(value.phc)>512 OR value.expires_at IS NULL
    OR NOT isfinite(value.expires_at) OR value.expires_at <= clock_timestamp()
    OR value.phc !~ '^\$argon2id\$v=19\$m=65536,t=3,p=1\$[A-Za-z0-9+/]{22,43}\$[A-Za-z0-9+/]{43}$' THEN
  RAISE EXCEPTION 'invalid recovery verifier profile or expiry';
 END IF;
 -- Decode only after the bounded alphabet/profile check; errors never include input.
 BEGIN
  salt := decode(split_part(value.phc,'$',5) || repeat('=', (4-length(split_part(value.phc,'$',5))%4)%4),'base64');
  digest := decode(split_part(value.phc,'$',6) || '=','base64');
 EXCEPTION WHEN others THEN RAISE EXCEPTION 'invalid recovery verifier encoding';
 END;
 IF octet_length(salt) NOT BETWEEN 16 AND 32 OR octet_length(digest)<>32
    OR rtrim(replace(encode(salt,'base64'),E'\n',''),'=')<>split_part(value.phc,'$',5)
    OR rtrim(replace(encode(digest,'base64'),E'\n',''),'=')<>split_part(value.phc,'$',6) THEN
  RAISE EXCEPTION 'invalid recovery verifier encoding';
 END IF;
END
$input$;
DO $recovery$
DECLARE settings auth_settings; owner auth_users; value auth_recovery_input; issued_at timestamptz;
BEGIN
 SELECT * INTO STRICT settings FROM auth_settings WHERE id=1 FOR UPDATE;
 SELECT * INTO STRICT owner FROM auth_users WHERE role='owner' ORDER BY user_id FOR UPDATE;
 IF settings.initialization_state <> 'provisioned' OR settings.initial_owner_id<>owner.user_id
    OR owner.state NOT IN ('pending','active') THEN
  RAISE EXCEPTION 'recovery requires a provisioned pending or active owner';
 END IF;
 PERFORM session_id FROM auth_sessions WHERE user_id=owner.user_id ORDER BY session_id FOR UPDATE;
 SELECT * INTO STRICT value FROM auth_recovery_input;
 issued_at:=clock_timestamp();
 IF value.expires_at<=issued_at THEN RAISE EXCEPTION 'recovery input expired'; END IF;
 DELETE FROM auth_sessions WHERE user_id=owner.user_id;
 DELETE FROM auth_totp WHERE user_id=owner.user_id;
 UPDATE auth_users SET state='pending',password_phc=value.phc,temporary_expires_at=value.expires_at,
 credentials_version=credentials_version+1,updated_at=greatest(issued_at,created_at) WHERE user_id=owner.user_id;
 RAISE NOTICE 'local owner recovery complete; credential generation %',owner.credentials_version+1;
END
$recovery$;
COMMIT;
