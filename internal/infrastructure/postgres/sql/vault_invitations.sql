-- The invitations to the later versions of a vault, one per version. The
-- invitation to a first version is the vaults row itself.

-- The signer process inserts an invitation without any decision column and
-- open: that its deadline passed is recorded later, by the node's own clock.
-- name: VaultInvitationInsert :exec
INSERT INTO vault_invitations (
    invitation_id,
    vault_hash,
    vault_id,
    expires_at,
    received_at,
    created_at,
    updated_at
) VALUES (
    sqlc.arg('invitation_id'),
    sqlc.arg('vault_hash'),
    sqlc.arg('vault_id'),
    sqlc.arg('expires_at'),
    sqlc.arg('received_at'),
    sqlc.arg('created_at'),
    sqlc.arg('updated_at')
);

-- name: VaultInvitationFindByID :one
SELECT *
FROM vault_invitations
WHERE invitation_id = sqlc.arg('invitation_id');

-- name: VaultInvitationFindByHash :one
SELECT *
FROM vault_invitations
WHERE vault_hash = sqlc.arg('vault_hash');

-- The invitations of a vault, reached through its versions.
-- name: VaultInvitationSelectByVault :many
SELECT i.*
FROM vault_versions AS v
JOIN vault_invitations AS i ON i.vault_hash = v.vault_hash
WHERE v.vault_id = sqlc.arg('vault_id')
ORDER BY i.received_at, i.invitation_id;

-- The managers decide once, and only on an invitation of the vault the
-- caller locked that nobody decided and whose deadline was not recorded as
-- passed.
-- name: VaultInvitationSetManagerDecision :execrows
UPDATE vault_invitations
SET manager_decision = sqlc.arg('manager_decision'),
    manager_artifact_bytes = sqlc.arg('manager_artifact_bytes'),
    manager_artifact_hash = sqlc.arg('manager_artifact_hash'),
    manager_decided_at = sqlc.arg('manager_decided_at'),
    updated_at = sqlc.arg('updated_at')
WHERE invitation_id = sqlc.arg('invitation_id')
  AND vault_id = sqlc.arg('vault_id')
  AND manager_decision IS NULL
  AND node_rejected_at IS NULL
  AND expired_at IS NULL;

-- The managers revoke an acceptance of theirs once, on an invitation of the
-- vault the caller locked.
-- name: VaultInvitationSetRevocation :execrows
UPDATE vault_invitations
SET revocation_artifact_bytes = sqlc.arg('revocation_artifact_bytes'),
    revocation_artifact_hash = sqlc.arg('revocation_artifact_hash'),
    revoked_at = sqlc.arg('revoked_at'),
    updated_at = sqlc.arg('updated_at')
WHERE invitation_id = sqlc.arg('invitation_id')
  AND vault_id = sqlc.arg('vault_id')
  AND manager_decision = 'accepted'
  AND revoked_at IS NULL;

-- The node rejects on its own once, and only an invitation of the vault the
-- caller locked that nobody decided and whose deadline was not recorded as
-- passed.
-- name: VaultInvitationSetNodeRejection :execrows
UPDATE vault_invitations
SET node_rejection_bytes = sqlc.arg('node_rejection_bytes'),
    node_rejection_hash = sqlc.arg('node_rejection_hash'),
    node_rejected_at = sqlc.arg('node_rejected_at'),
    updated_at = sqlc.arg('updated_at')
WHERE invitation_id = sqlc.arg('invitation_id')
  AND vault_id = sqlc.arg('vault_id')
  AND manager_decision IS NULL
  AND node_rejected_at IS NULL
  AND expired_at IS NULL;

-- The deadline passed with no decision, on an invitation of the vault the
-- caller locked.
-- name: VaultInvitationMarkExpired :execrows
UPDATE vault_invitations
SET expired_at = sqlc.arg('at'),
    updated_at = sqlc.arg('at')
WHERE vault_id = sqlc.arg('vault_id')
  AND vault_hash = sqlc.arg('vault_hash')
  AND manager_decision IS NULL
  AND node_rejected_at IS NULL
  AND expired_at IS NULL;

-- The first notice that the version expired is kept; later ones are not.
-- name: VaultInvitationRecordExpiryNotice :execrows
UPDATE vault_invitations
SET expiry_notice_canonical = sqlc.arg('expiry_notice_canonical'),
    expiry_notice_at = sqlc.arg('expiry_notice_at'),
    updated_at = sqlc.arg('expiry_notice_at')
WHERE vault_id = sqlc.arg('vault_id')
  AND vault_hash = sqlc.arg('vault_hash')
  AND expiry_notice_canonical IS NULL;

-- Invitations still pending whose deadline has come, the longest overdue
-- first, outside the vaults marked as restored from a backup and the vaults
-- this node gave up its seat in: the node signs nothing in those. The
-- deadline alone decides: an invitation received after its own deadline is
-- rejected like one whose deadline came while it was stored. A joining vault
-- is no exception: a joining node rejects like any participant.
-- name: VaultInvitationSelectDue :many
SELECT i.*
FROM vault_invitations AS i
JOIN vaults AS a ON a.vault_id = i.vault_id
WHERE i.state = 'pending'
  AND i.expires_at <= sqlc.arg('now')
  AND NOT a.restored_from_backup
  AND a.membership = 'member'
ORDER BY i.expires_at, i.invitation_id
LIMIT sqlc.arg('batch_limit')::bigint;

-- Invitations still pending past their deadline in the vaults marked as
-- restored, and in the vaults this node gave up its seat in, are recorded as
-- expired with no decision, at most batch_limit of them, the longest overdue
-- first; rows another transaction holds are left for the next call. In a
-- vault the node left this is the one thing still written: it records no
-- decision and nothing the hub sent, only that the node's own clock passed
-- the deadline, so the managers no longer see the invitation as open. The
-- vault row is locked with the invitation, as every other writer of a
-- vault's invitations does first, so a unit holding the vault (one evicting
-- it under a bound lock) never waits on this sweep.
-- name: VaultInvitationExpireUnsignable :execrows
UPDATE vault_invitations
SET expired_at = sqlc.arg('now'),
    updated_at = sqlc.arg('now')
WHERE invitation_id IN (
    SELECT due.invitation_id
    FROM vault_invitations AS due
    JOIN vaults AS a ON a.vault_id = due.vault_id
    WHERE due.state = 'pending'
      AND due.expires_at <= sqlc.arg('now')
      AND (a.restored_from_backup OR a.membership = 'replaced')
    ORDER BY due.expires_at, due.invitation_id
    LIMIT sqlc.arg('batch_limit')::bigint
    FOR UPDATE OF due, a SKIP LOCKED
);

-- The managers' list of invitations: the first versions of vaults (the
-- vaults row, in the states an invitation to it can be in) and every later
-- version's invitation, under one filter and one order, in one statement, so
-- the page boundary falls in the same place for both kinds. A joining vault
-- is not an invitation of its own; its proposals are listed as later
-- versions. Ties are broken by the invitation id, then the kind, in the
-- direction of the sort.
--
-- The shown state of a later version's invitation is, in order:
--   * final: the node made its version final;
--   * rejected: this signer rejected it, its managers or the node itself;
--   * withdrawn: its version is withdrawn or the managers revoked their
--     acceptance;
--   * withdrawn: undecided (pending, or expired with no decision) and no
--     longer one the node can take. It can take an undecided version of a
--     vault it is joining, or of a vault it holds a seat in, has recorded no
--     conflict in, and whose current final version the version follows one
--     deeper; nothing else;
--   * expired: pending, and its deadline has come by the caller's clock (now)
--     though the expiry sweep has not taken it yet -- a version the node
--     first saw after its deadline included, until the node's own rejection
--     of it is stored;
--   * the invitation's own state otherwise.
-- InvitationCountShown repeats this rule word for word; the two change
-- together, and a storage test holds them to one answer per invitation. The
-- vault a later version's line names is read off its version row, so a
-- narrowing to one vault is an index condition on the versions of that vault
-- rather than a filter over every invitation.
-- name: InvitationSelectShown :many
WITH shown AS (
    SELECT a.vault_id AS invitation_id,
           'vault'::text AS kind,
           a.vault_id,
           a.vault_hash,
           0::bigint AS sequence,
           (CASE WHEN a.state = 'invited' THEN 'pending' ELSE a.state END)::text AS shown_state,
           a.received_at,
           a.expires_at
    FROM vaults AS a
    WHERE a.state IN ('invited', 'accepted', 'rejected', 'expired')
    UNION ALL
    SELECT i.invitation_id,
           'replacement'::text,
           w.vault_id,
           i.vault_hash,
           w.sequence,
           (CASE WHEN w.status = 'final' THEN 'final'
                 WHEN i.state = 'rejected' THEN 'rejected'
                 WHEN w.status = 'withdrawn' OR i.revoked_at IS NOT NULL THEN 'withdrawn'
                 WHEN i.state IN ('pending', 'expired') AND NOT COALESCE(
                     a.state = 'joining'
                     OR (a.state IN ('accepted', 'joined')
                         AND a.membership = 'member'
                         AND w.sequence = a.final_sequence + 1
                         AND w.previous_vault_hash IS NOT DISTINCT FROM (
                             CASE WHEN a.final_sequence = 0 THEN a.vault_hash
                                  ELSE (SELECT f.vault_hash
                                        FROM vault_versions AS f
                                        WHERE f.vault_id = a.vault_id
                                          AND f.sequence = a.final_sequence
                                          AND f.status = 'final') END)
                         AND NOT EXISTS (SELECT 1 FROM vault_conflicts AS c WHERE c.vault_id = a.vault_id)),
                     false) THEN 'withdrawn'
                 WHEN i.state = 'pending' AND i.expires_at <= sqlc.arg('now') THEN 'expired'
                 ELSE i.state END)::text,
           i.received_at,
           i.expires_at
    FROM vault_invitations AS i
    JOIN vault_versions AS w ON w.vault_id = i.vault_id AND w.vault_hash = i.vault_hash
    JOIN vaults AS a ON a.vault_id = i.vault_id
)
SELECT shown.invitation_id, shown.kind, shown.vault_id, shown.vault_hash, shown.sequence,
       shown.shown_state, shown.received_at, shown.expires_at
FROM shown
WHERE (cardinality(sqlc.arg('states')::text[]) = 0 OR shown.shown_state = ANY (sqlc.arg('states')::text[]))
  AND (cardinality(sqlc.arg('invitation_ids')::text[]::uuid[]) = 0
       OR shown.invitation_id = ANY (sqlc.arg('invitation_ids')::text[]::uuid[]))
  AND (cardinality(sqlc.arg('vault_ids')::text[]::uuid[]) = 0 OR shown.vault_id = ANY (sqlc.arg('vault_ids')::text[]::uuid[]))
  AND (cardinality(sqlc.arg('kinds')::text[]) = 0 OR shown.kind = ANY (sqlc.arg('kinds')::text[]))
ORDER BY
    CASE WHEN sqlc.arg('order_by')::text = 'received_at' AND NOT sqlc.arg('order_desc')::boolean
        THEN shown.received_at END ASC,
    CASE WHEN sqlc.arg('order_by')::text = 'received_at' AND sqlc.arg('order_desc')::boolean
        THEN shown.received_at END DESC,
    CASE WHEN sqlc.arg('order_by')::text = 'expires_at' AND NOT sqlc.arg('order_desc')::boolean
        THEN shown.expires_at END ASC,
    CASE WHEN sqlc.arg('order_by')::text = 'expires_at' AND sqlc.arg('order_desc')::boolean
        THEN shown.expires_at END DESC,
    CASE WHEN NOT sqlc.arg('order_desc')::boolean THEN shown.invitation_id END ASC,
    CASE WHEN sqlc.arg('order_desc')::boolean THEN shown.invitation_id END DESC,
    CASE WHEN NOT sqlc.arg('order_desc')::boolean THEN shown.kind END ASC,
    CASE WHEN sqlc.arg('order_desc')::boolean THEN shown.kind END DESC
LIMIT sqlc.arg('page_limit')::bigint OFFSET sqlc.arg('page_offset')::bigint;

-- The managers' list counted under the same filter, with InvitationSelectShown's
-- rule for the shown state.
-- name: InvitationCountShown :one
WITH shown AS (
    SELECT a.vault_id AS invitation_id,
           'vault'::text AS kind,
           a.vault_id,
           (CASE WHEN a.state = 'invited' THEN 'pending' ELSE a.state END)::text AS shown_state
    FROM vaults AS a
    WHERE a.state IN ('invited', 'accepted', 'rejected', 'expired')
    UNION ALL
    SELECT i.invitation_id,
           'replacement'::text,
           w.vault_id,
           (CASE WHEN w.status = 'final' THEN 'final'
                 WHEN i.state = 'rejected' THEN 'rejected'
                 WHEN w.status = 'withdrawn' OR i.revoked_at IS NOT NULL THEN 'withdrawn'
                 WHEN i.state IN ('pending', 'expired') AND NOT COALESCE(
                     a.state = 'joining'
                     OR (a.state IN ('accepted', 'joined')
                         AND a.membership = 'member'
                         AND w.sequence = a.final_sequence + 1
                         AND w.previous_vault_hash IS NOT DISTINCT FROM (
                             CASE WHEN a.final_sequence = 0 THEN a.vault_hash
                                  ELSE (SELECT f.vault_hash
                                        FROM vault_versions AS f
                                        WHERE f.vault_id = a.vault_id
                                          AND f.sequence = a.final_sequence
                                          AND f.status = 'final') END)
                         AND NOT EXISTS (SELECT 1 FROM vault_conflicts AS c WHERE c.vault_id = a.vault_id)),
                     false) THEN 'withdrawn'
                 WHEN i.state = 'pending' AND i.expires_at <= sqlc.arg('now') THEN 'expired'
                 ELSE i.state END)::text
    FROM vault_invitations AS i
    JOIN vault_versions AS w ON w.vault_id = i.vault_id AND w.vault_hash = i.vault_hash
    JOIN vaults AS a ON a.vault_id = i.vault_id
)
SELECT count(*)
FROM shown
WHERE (cardinality(sqlc.arg('states')::text[]) = 0 OR shown.shown_state = ANY (sqlc.arg('states')::text[]))
  AND (cardinality(sqlc.arg('invitation_ids')::text[]::uuid[]) = 0
       OR shown.invitation_id = ANY (sqlc.arg('invitation_ids')::text[]::uuid[]))
  AND (cardinality(sqlc.arg('vault_ids')::text[]::uuid[]) = 0 OR shown.vault_id = ANY (sqlc.arg('vault_ids')::text[]::uuid[]))
  AND (cardinality(sqlc.arg('kinds')::text[]) = 0 OR shown.kind = ANY (sqlc.arg('kinds')::text[]));
