-- name: CeremonyAttemptMarkNonTerminalNativeStateLost :execrows
UPDATE ceremony_attempts
SET state = 'native_state_lost',
    error_code = 'native_state_lost',
    error_detail = 'the signer process restarted while this attempt was live',
    started_at = COALESCE(started_at, sqlc.arg('ended_at')),
    ended_at = sqlc.arg('ended_at'),
    updated_at = sqlc.arg('ended_at')
WHERE state IN ('pending', 'running');

-- Quarantine incomplete native work, not a share a key generation or a
-- change of access committed. A committed share can remain pending while its
-- self-test and certificate complete; quarantining it on restart would make
-- an otherwise recoverable activation impossible.
-- name: KeyMaterialQuarantinePending :execrows
UPDATE key_material AS m
SET state = 'quarantined',
    updated_at = sqlc.arg('updated_at')
WHERE m.state = 'pending'
  AND NOT EXISTS (
      SELECT 1
      FROM ceremony_attempts AS a
      WHERE a.account_id = m.account_id
        AND a.key_epoch = m.key_epoch
        AND a.kind IN ('dkg', 'change')
        AND a.state = 'succeeded'
  );

-- name: AccountEpochQuarantineWithQuarantinedMaterial :execrows
UPDATE account_epochs AS e
SET state = 'quarantined',
    failure_code = 'native_state_lost',
    failure_detail = 'local key material was quarantined after a signer process restart',
    updated_at = sqlc.arg('updated_at')
WHERE e.state NOT IN ('active', 'retired', 'failed', 'quarantined')
  AND EXISTS (
      SELECT 1
      FROM key_material AS m
      WHERE m.account_id = e.account_id
        AND m.key_epoch = e.key_epoch
        AND m.state = 'quarantined'
  );
