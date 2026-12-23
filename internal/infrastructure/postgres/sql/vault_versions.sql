-- The later versions of a vault (sequence 1 and above). The first version is
-- the vaults row itself and is read from there.

-- name: VaultVersionFindByHash :one
SELECT *
FROM vault_versions
WHERE vault_hash = sqlc.arg('vault_hash');

-- name: VaultVersionSelectByVault :many
SELECT *
FROM vault_versions
WHERE vault_id = sqlc.arg('vault_id')
ORDER BY sequence, received_at, vault_hash;

-- name: VaultVersionFindFinalAt :one
SELECT *
FROM vault_versions
WHERE vault_id = sqlc.arg('vault_id')
  AND sequence = sqlc.arg('sequence')
  AND status = 'final';

-- name: VaultVersionSelectRemovalOffers :many
SELECT *
FROM vault_versions
WHERE vault_id = sqlc.arg('vault_id')
  AND status = 'removal_offer'
ORDER BY sequence, received_at, vault_hash;

-- name: VaultVersionInsert :exec
INSERT INTO vault_versions (
    vault_hash,
    vault_id,
    sequence,
    previous_vault_hash,
    manifest_canonical,
    status,
    bound_to_hash,
    entry_canonical,
    withdrawal_cause,
    expires_at,
    received_at,
    status_at
) VALUES (
    sqlc.arg('vault_hash'),
    sqlc.arg('vault_id'),
    sqlc.arg('sequence'),
    sqlc.arg('previous_vault_hash'),
    sqlc.arg('manifest_canonical'),
    sqlc.arg('status'),
    sqlc.narg('bound_to_hash'),
    sqlc.narg('entry_canonical'),
    sqlc.narg('withdrawal_cause'),
    sqlc.arg('expires_at'),
    sqlc.arg('received_at'),
    sqlc.arg('status_at')
);

-- A final version stays final: the node's chain is never rewritten. A
-- withdrawn version stays withdrawn: it can no longer become final, and
-- moving it back would let a version the node gave up be decided again. The
-- statement leaves both alone. Only a provisional row names the proposal it
-- leads to, so every move clears that name.
-- name: VaultVersionUpdateStatus :execrows
UPDATE vault_versions
SET status = sqlc.arg('status'),
    withdrawal_cause = sqlc.narg('withdrawal_cause'),
    entry_canonical = sqlc.narg('entry_canonical'),
    bound_to_hash = NULL,
    status_at = sqlc.arg('status_at')
WHERE vault_hash = sqlc.arg('vault_hash')
  AND status NOT IN ('final', 'withdrawn');

-- Hashes among the given ones already stored as anything but a lineage entry
-- of this vault: a lineage entry is never stored over such a row.
-- name: VaultVersionCountStoredOtherwise :one
SELECT count(*)
FROM vault_versions
WHERE vault_hash = ANY (sqlc.arg('vault_hashes')::text[])
  AND (status <> 'provisional' OR vault_id <> sqlc.arg('vault_id'));

-- A lineage entry a joining node stores on the way to a proposal. An entry
-- already stored is reused: it now leads to the newest proposal.
-- name: VaultVersionUpsertProvisional :exec
INSERT INTO vault_versions (
    vault_hash,
    vault_id,
    sequence,
    previous_vault_hash,
    manifest_canonical,
    status,
    bound_to_hash,
    entry_canonical,
    withdrawal_cause,
    expires_at,
    received_at,
    status_at
) VALUES (
    sqlc.arg('vault_hash'),
    sqlc.arg('vault_id'),
    sqlc.arg('sequence'),
    sqlc.arg('previous_vault_hash'),
    sqlc.arg('manifest_canonical'),
    'provisional',
    sqlc.arg('bound_to_hash'),
    sqlc.arg('entry_canonical'),
    NULL,
    sqlc.arg('expires_at'),
    sqlc.arg('received_at'),
    sqlc.arg('received_at')
)
ON CONFLICT (vault_hash) DO UPDATE
SET bound_to_hash = EXCLUDED.bound_to_hash,
    status_at = EXCLUDED.status_at
WHERE vault_versions.status = 'provisional'
  AND vault_versions.vault_id = EXCLUDED.vault_id;

-- A provisional row is kept while some stored proposal of the vault reaches
-- it by walking back through provisional rows from the proposal's previous
-- version. UNION stops the walk on a cycle; the vault holds a bounded number
-- of rows, so the walk is bounded too.
-- name: VaultVersionPruneProvisional :execrows
WITH RECURSIVE path AS (
    SELECT proposal.previous_vault_hash AS vault_hash
    FROM vault_versions AS proposal
    WHERE proposal.vault_id = sqlc.arg('vault_id')
      AND proposal.status <> 'provisional'
    UNION
    SELECT step.previous_vault_hash
    FROM vault_versions AS step
    JOIN path ON path.vault_hash = step.vault_hash
    WHERE step.vault_id = sqlc.arg('vault_id')
      AND step.status = 'provisional'
)
DELETE FROM vault_versions
WHERE vault_versions.vault_id = sqlc.arg('vault_id')
  AND vault_versions.status = 'provisional'
  AND vault_versions.vault_hash NOT IN (SELECT path.vault_hash FROM path);

-- Every provisional row of a vault: for a joining vault whose first version
-- was replaced, the stored entries no longer lead anywhere from it; for one
-- that joined the node's chain, the entries its lineage did not make final
-- lead only to proposals off that chain.
-- name: VaultVersionDeleteAllProvisional :execrows
DELETE FROM vault_versions
WHERE vault_id = sqlc.arg('vault_id')
  AND status = 'provisional';

-- An undecided proposal and its invitation: no decision of either kind, not
-- final, not a lineage entry and not named by a removal record.
-- name: VaultVersionDropProposal :execrows
WITH victim AS (
    SELECT v.vault_hash
    FROM vault_versions AS v
    LEFT JOIN vault_invitations AS i ON i.vault_hash = v.vault_hash
    WHERE v.vault_id = sqlc.arg('vault_id')
      AND v.vault_hash = sqlc.arg('vault_hash')
      AND v.status NOT IN ('final', 'provisional')
      AND i.manager_decision IS NULL
      AND i.node_rejected_at IS NULL
      AND i.revoked_at IS NULL
      AND NOT EXISTS (
          SELECT 1 FROM vault_removal_records AS r
          WHERE r.vault_id = v.vault_id
            AND r.removing_vault_hash = v.vault_hash)
), gone AS (
    DELETE FROM vault_invitations
    WHERE vault_invitations.vault_hash IN (SELECT victim.vault_hash FROM victim)
    RETURNING vault_invitations.vault_hash
)
DELETE FROM vault_versions
WHERE vault_versions.vault_hash IN (SELECT victim.vault_hash FROM victim);

-- The versions of one previous version that carry no decision of either kind.
-- name: VaultVersionCountUndecided :one
SELECT count(*)
FROM vault_versions AS v
LEFT JOIN vault_invitations AS i ON i.vault_hash = v.vault_hash
WHERE v.vault_id = sqlc.arg('vault_id')
  AND v.previous_vault_hash = sqlc.arg('previous')
  AND v.status NOT IN ('final', 'provisional')
  AND i.manager_decision IS NULL
  AND i.node_rejected_at IS NULL;

-- When the bound is reached, the oldest received version of the previous
-- version with no decision of either kind goes, with its invitation. A
-- version a removal record names is never chosen, whatever previous version
-- the record was filed under: the record keeps the version it names.
-- name: VaultVersionEvictOldestUndecided :execrows
WITH counted AS (
    SELECT count(*) AS n
    FROM vault_versions AS v
    LEFT JOIN vault_invitations AS i ON i.vault_hash = v.vault_hash
    WHERE v.vault_id = sqlc.arg('vault_id')
      AND v.previous_vault_hash = sqlc.arg('previous')
      AND v.status NOT IN ('final', 'provisional')
      AND i.manager_decision IS NULL
      AND i.node_rejected_at IS NULL
), victim AS (
    SELECT v.vault_hash
    FROM vault_versions AS v
    LEFT JOIN vault_invitations AS i ON i.vault_hash = v.vault_hash
    WHERE v.vault_id = sqlc.arg('vault_id')
      AND v.previous_vault_hash = sqlc.arg('previous')
      AND v.status NOT IN ('final', 'provisional')
      AND i.manager_decision IS NULL
      AND i.node_rejected_at IS NULL
      AND i.revoked_at IS NULL
      AND NOT EXISTS (
          SELECT 1 FROM vault_removal_records AS r
          WHERE r.vault_id = v.vault_id
            AND r.removing_vault_hash = v.vault_hash)
      AND (SELECT counted.n FROM counted) >= sqlc.arg('bound')::bigint
    ORDER BY v.received_at, v.vault_hash
    LIMIT 1
), gone AS (
    DELETE FROM vault_invitations
    WHERE vault_invitations.vault_hash IN (SELECT victim.vault_hash FROM victim)
    RETURNING vault_invitations.vault_hash
)
DELETE FROM vault_versions
WHERE vault_versions.vault_hash IN (SELECT victim.vault_hash FROM victim);

-- The versions of one previous version whose only decision is the node's own
-- rejection.
-- name: VaultVersionCountOwnRejections :one
SELECT count(*)
FROM vault_versions AS v
JOIN vault_invitations AS i ON i.vault_hash = v.vault_hash
WHERE v.vault_id = sqlc.arg('vault_id')
  AND v.previous_vault_hash = sqlc.arg('previous')
  AND v.status NOT IN ('final', 'provisional')
  AND i.node_rejected_at IS NOT NULL
  AND i.manager_decision IS NULL;

-- When the bound is reached, the oldest received version the node itself
-- rejected goes, with its invitation, but only once both its deadline and the
-- rejection lie at or before the cutoff (the caller's clock less the
-- retention): a rejection forgotten earlier could be followed by a manager
-- acceptance of the same version after the node's clock stepped back.
-- name: VaultVersionEvictOldestOwnRejection :execrows
WITH counted AS (
    SELECT count(*) AS n
    FROM vault_versions AS v
    JOIN vault_invitations AS i ON i.vault_hash = v.vault_hash
    WHERE v.vault_id = sqlc.arg('vault_id')
      AND v.previous_vault_hash = sqlc.arg('previous')
      AND v.status NOT IN ('final', 'provisional')
      AND i.node_rejected_at IS NOT NULL
      AND i.manager_decision IS NULL
), victim AS (
    SELECT v.vault_hash
    FROM vault_versions AS v
    JOIN vault_invitations AS i ON i.vault_hash = v.vault_hash
    WHERE v.vault_id = sqlc.arg('vault_id')
      AND v.previous_vault_hash = sqlc.arg('previous')
      AND v.status NOT IN ('final', 'provisional')
      AND i.node_rejected_at IS NOT NULL
      AND i.manager_decision IS NULL
      AND i.revoked_at IS NULL
      AND v.expires_at <= sqlc.arg('cutoff')
      AND i.node_rejected_at <= sqlc.arg('cutoff')
      AND NOT EXISTS (
          SELECT 1 FROM vault_removal_records AS r
          WHERE r.vault_id = v.vault_id
            AND r.removing_vault_hash = v.vault_hash)
      AND (SELECT counted.n FROM counted) >= sqlc.arg('bound')::bigint
    ORDER BY v.received_at, v.vault_hash
    LIMIT 1
), gone AS (
    DELETE FROM vault_invitations
    WHERE vault_invitations.vault_hash IN (SELECT victim.vault_hash FROM victim)
    RETURNING vault_invitations.vault_hash
)
DELETE FROM vault_versions
WHERE vault_versions.vault_hash IN (SELECT victim.vault_hash FROM victim);

-- The proposals the node rejected on its own in every joining vault whose
-- managers have decided nothing: no manager decision on any invitation, no
-- removal record and no acceptance known only by hash.
-- name: VaultVersionCountNewcomerRejections :one
SELECT count(*)
FROM vaults AS a
JOIN vault_versions AS v ON v.vault_id = a.vault_id
JOIN vault_invitations AS i ON i.vault_hash = v.vault_hash
WHERE a.state = 'joining'
  AND v.status NOT IN ('final', 'provisional')
  AND i.node_rejected_at IS NOT NULL
  AND i.manager_decision IS NULL
  AND NOT EXISTS (
      SELECT 1
      FROM vault_versions AS dv
      JOIN vault_invitations AS di ON di.vault_hash = dv.vault_hash
      WHERE dv.vault_id = a.vault_id
        AND di.manager_decision IS NOT NULL)
  AND NOT EXISTS (SELECT 1 FROM vault_removal_records AS dr WHERE dr.vault_id = a.vault_id)
  AND NOT EXISTS (SELECT 1 FROM vault_hash_only_acceptances AS dh WHERE dh.vault_id = a.vault_id);

-- The oldest received of those proposals that may go: in a vault other than
-- the one being rejected, with its deadline and rejection both at or before
-- the cutoff. Its vault row is locked; a vault another transaction holds is
-- passed over, and so is a proposal this call already tried and kept.
--
-- "The managers decided" is wider here than for replacing a joining vault's
-- first version: eviction also spares a vault with a removal record or an
-- acceptance known only by hash, since each is a decision about the vault
-- that deleting it would lose, while the first version only has to stay
-- fixed once a manager decided on one of its invitations.
-- name: VaultVersionNewcomerRejectionVictim :one
SELECT v.vault_id, v.vault_hash
FROM vaults AS a
JOIN vault_versions AS v ON v.vault_id = a.vault_id
JOIN vault_invitations AS i ON i.vault_hash = v.vault_hash
WHERE a.state = 'joining'
  AND a.vault_id <> sqlc.arg('rejecting')
  AND NOT (v.vault_hash = ANY (sqlc.arg('tried')::text[]))
  AND v.status NOT IN ('final', 'provisional')
  AND i.node_rejected_at IS NOT NULL
  AND i.manager_decision IS NULL
  AND i.revoked_at IS NULL
  AND v.expires_at <= sqlc.arg('cutoff')
  AND i.node_rejected_at <= sqlc.arg('cutoff')
  AND NOT EXISTS (
      SELECT 1
      FROM vault_versions AS dv
      JOIN vault_invitations AS di ON di.vault_hash = dv.vault_hash
      WHERE dv.vault_id = a.vault_id
        AND di.manager_decision IS NOT NULL)
  AND NOT EXISTS (SELECT 1 FROM vault_removal_records AS dr WHERE dr.vault_id = a.vault_id)
  AND NOT EXISTS (SELECT 1 FROM vault_hash_only_acceptances AS dh WHERE dh.vault_id = a.vault_id)
ORDER BY v.received_at, v.vault_hash
LIMIT 1
FOR UPDATE OF a SKIP LOCKED;

-- Deletes the chosen proposal and its invitation, checking again, now that
-- its vault is locked, that it may still go: a decision committed after the
-- choice keeps it.
-- name: VaultVersionEvictNewcomerRejection :execrows
WITH victim AS (
    SELECT v.vault_hash
    FROM vaults AS a
    JOIN vault_versions AS v ON v.vault_id = a.vault_id
    JOIN vault_invitations AS i ON i.vault_hash = v.vault_hash
    WHERE a.vault_id = sqlc.arg('vault_id')
      AND v.vault_hash = sqlc.arg('vault_hash')
      AND a.state = 'joining'
      AND v.status NOT IN ('final', 'provisional')
      AND i.node_rejected_at IS NOT NULL
      AND i.manager_decision IS NULL
      AND i.revoked_at IS NULL
      AND v.expires_at <= sqlc.arg('cutoff')
      AND i.node_rejected_at <= sqlc.arg('cutoff')
      AND NOT EXISTS (
          SELECT 1 FROM vault_removal_records AS r
          WHERE r.vault_id = v.vault_id
            AND r.removing_vault_hash = v.vault_hash)
      AND NOT EXISTS (
          SELECT 1
          FROM vault_versions AS dv
          JOIN vault_invitations AS di ON di.vault_hash = dv.vault_hash
          WHERE dv.vault_id = a.vault_id
            AND di.manager_decision IS NOT NULL)
      AND NOT EXISTS (SELECT 1 FROM vault_removal_records AS dr WHERE dr.vault_id = a.vault_id)
      AND NOT EXISTS (SELECT 1 FROM vault_hash_only_acceptances AS dh WHERE dh.vault_id = a.vault_id)
), gone AS (
    DELETE FROM vault_invitations
    WHERE vault_invitations.vault_hash IN (SELECT victim.vault_hash FROM victim)
    RETURNING vault_invitations.vault_hash
)
DELETE FROM vault_versions
WHERE vault_versions.vault_hash IN (SELECT victim.vault_hash FROM victim);

-- Whether the node may sign one more rejection of a version of the previous
-- version, read before it signs: fewer rejections of its own than the bound
-- are kept there, or one of them may go under the same conditions as
-- VaultVersionEvictOldestOwnRejection. A plain read that locks and deletes
-- nothing; the unit that stores the rejection makes the room under the vault
-- lock.
-- name: VaultVersionOwnRejectionSlot :one
SELECT ((
    SELECT count(*)
    FROM vault_versions AS v
    JOIN vault_invitations AS i ON i.vault_hash = v.vault_hash
    WHERE v.vault_id = sqlc.arg('vault_id')
      AND v.previous_vault_hash = sqlc.arg('previous')
      AND v.status NOT IN ('final', 'provisional')
      AND i.node_rejected_at IS NOT NULL
      AND i.manager_decision IS NULL
) < sqlc.arg('bound')::bigint OR EXISTS (
    SELECT 1
    FROM vault_versions AS v
    JOIN vault_invitations AS i ON i.vault_hash = v.vault_hash
    WHERE v.vault_id = sqlc.arg('vault_id')
      AND v.previous_vault_hash = sqlc.arg('previous')
      AND v.status NOT IN ('final', 'provisional')
      AND i.node_rejected_at IS NOT NULL
      AND i.manager_decision IS NULL
      AND i.revoked_at IS NULL
      AND v.expires_at <= sqlc.arg('cutoff')
      AND i.node_rejected_at <= sqlc.arg('cutoff')
      AND NOT EXISTS (
          SELECT 1 FROM vault_removal_records AS r
          WHERE r.vault_id = v.vault_id
            AND r.removing_vault_hash = v.vault_hash)
))::boolean AS free;

-- Whether the node may sign one more rejection of a proposal in a joining
-- vault whose managers decided nothing, read before it signs: fewer such
-- rejections than the bound are kept across those vaults, or one of them may
-- go under the same conditions as VaultVersionNewcomerRejectionVictim. A
-- plain read that locks and deletes nothing.
-- name: VaultVersionNewcomerRejectionSlot :one
SELECT ((
    SELECT count(*)
    FROM vaults AS a
    JOIN vault_versions AS v ON v.vault_id = a.vault_id
    JOIN vault_invitations AS i ON i.vault_hash = v.vault_hash
    WHERE a.state = 'joining'
      AND v.status NOT IN ('final', 'provisional')
      AND i.node_rejected_at IS NOT NULL
      AND i.manager_decision IS NULL
      AND NOT EXISTS (
          SELECT 1
          FROM vault_versions AS dv
          JOIN vault_invitations AS di ON di.vault_hash = dv.vault_hash
          WHERE dv.vault_id = a.vault_id
            AND di.manager_decision IS NOT NULL)
      AND NOT EXISTS (SELECT 1 FROM vault_removal_records AS dr WHERE dr.vault_id = a.vault_id)
      AND NOT EXISTS (SELECT 1 FROM vault_hash_only_acceptances AS dh WHERE dh.vault_id = a.vault_id)
) < sqlc.arg('bound')::bigint OR EXISTS (
    SELECT 1
    FROM vaults AS a
    JOIN vault_versions AS v ON v.vault_id = a.vault_id
    JOIN vault_invitations AS i ON i.vault_hash = v.vault_hash
    WHERE a.state = 'joining'
      AND a.vault_id <> sqlc.arg('rejecting')
      AND v.status NOT IN ('final', 'provisional')
      AND i.node_rejected_at IS NOT NULL
      AND i.manager_decision IS NULL
      AND i.revoked_at IS NULL
      AND v.expires_at <= sqlc.arg('cutoff')
      AND i.node_rejected_at <= sqlc.arg('cutoff')
      AND NOT EXISTS (
          SELECT 1 FROM vault_removal_records AS r
          WHERE r.vault_id = v.vault_id
            AND r.removing_vault_hash = v.vault_hash)
      AND NOT EXISTS (
          SELECT 1
          FROM vault_versions AS dv
          JOIN vault_invitations AS di ON di.vault_hash = dv.vault_hash
          WHERE dv.vault_id = a.vault_id
            AND di.manager_decision IS NOT NULL)
      AND NOT EXISTS (SELECT 1 FROM vault_removal_records AS dr WHERE dr.vault_id = a.vault_id)
      AND NOT EXISTS (SELECT 1 FROM vault_hash_only_acceptances AS dh WHERE dh.vault_id = a.vault_id)
))::boolean AS free;

-- The proposals a vault still holds: every version that is not a lineage
-- entry.
-- name: VaultVersionCountProposals :one
SELECT count(*)
FROM vault_versions
WHERE vault_id = sqlc.arg('vault_id')
  AND status <> 'provisional';

-- The hashes among the given ones that name a version of another vault than
-- the one given: a later version stored for it, or its first version. A plain
-- read: the other vaults are not locked.
-- name: VaultVersionHashesOfOtherVaults :many
SELECT v.vault_hash
FROM vault_versions AS v
WHERE v.vault_hash = ANY (sqlc.arg('vault_hashes')::text[])
  AND v.vault_id <> sqlc.arg('vault_id')
UNION
SELECT a.vault_hash
FROM vaults AS a
WHERE a.vault_hash = ANY (sqlc.arg('vault_hashes')::text[])
  AND a.vault_id <> sqlc.arg('vault_id');
