package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/pgconv"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres/sqlc"
)

// AddKnown records participants the node knows in a vault; one already known
// from the same version is left as it is.
func (r *VaultVersionRepo) AddKnown(
	ctx context.Context,
	vaultID ids.VaultID,
	p []vault.KnownParticipant,
	changedAt time.Time,
) error {
	client := r.TxClient(ctx)

	for _, participant := range p {
		params, err := r.encoder.KnownParticipant(vaultID, participant, changedAt)
		if err != nil {
			return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "encoding known participant")
		}

		err = r.sql.VaultKnownParticipantInsert(ctx, client, params)
		if err != nil {
			return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "recording known participant")
		}
	}

	return nil
}

// AddRemoved records participants removed from a vault; one already removed
// keeps the version that removed it first.
func (r *VaultVersionRepo) AddRemoved(
	ctx context.Context,
	vaultID ids.VaultID,
	p []vault.RemovedParticipant,
	changedAt time.Time,
) error {
	client := r.TxClient(ctx)

	for _, participant := range p {
		params := r.encoder.RemovedParticipant(vaultID, participant, changedAt)

		err := r.sql.VaultRemovedParticipantInsert(ctx, client, params)
		if err != nil {
			return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "recording removed participant")
		}
	}

	return nil
}

// Membership reads whether the node still holds a seat in a vault, from its
// row; false when the vault has no row. One statement, read inside the
// caller's unit when one is open.
func (r *VaultVersionRepo) Membership(ctx context.Context, vaultID ids.VaultID) (vault.Membership, bool, error) {
	row, found, err := lookup(r.sql.VaultFindByVaultID(ctx, r.Client(ctx), vaultID.UUID()))
	if err != nil {
		return "", false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading vault membership")
	}

	if !found {
		return "", false, nil
	}

	stored, err := r.decoder.Vault(row)
	if err != nil {
		return "", false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding vault membership")
	}

	return stored.Membership, true, nil
}

// RemovedParticipants reads every participant the node knows was removed
// from a vault. It is one statement, read inside the caller's unit when one is
// open, so a session check reads it in the same unit as the version it runs
// under.
func (r *VaultVersionRepo) RemovedParticipants(
	ctx context.Context, vaultID ids.VaultID,
) ([]vault.RemovedParticipant, error) {
	rows, err := r.sql.VaultRemovedParticipantSelectByVault(ctx, r.Client(ctx), vaultID.UUID())
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading removed participants")
	}

	removed, err := r.decoder.RemovedParticipants(rows)
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding removed participants")
	}

	return removed, nil
}

// InsertConflict records a conflict and reports whether it did: false when
// the vault holds vault.MaxConflictsPerVault conflicts already or this pair
// is recorded.
func (r *VaultVersionRepo) InsertConflict(ctx context.Context, vaultID ids.VaultID, c vault.Conflict) (bool, error) {
	client := r.TxClient(ctx)

	params, err := r.encoder.ConflictInsert(vaultID, c, vault.MaxConflictsPerVault)
	if err != nil {
		return false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "encoding vault conflict")
	}

	affected, err := r.sql.VaultConflictInsert(ctx, client, params)
	if err != nil {
		return false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "recording vault conflict")
	}

	return affected == 1, nil
}

// Conflicts lists every recorded conflict of every vault, for the hub
// session to report. At most vault.MaxConflictsPerVault per vault.
func (r *VaultVersionRepo) Conflicts(ctx context.Context) ([]vault.VaultConflict, error) {
	rows, err := r.sql.VaultConflictSelectAll(ctx, r.Client(ctx))
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "listing vault conflicts")
	}

	conflicts, err := r.decoder.Conflicts(rows)
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding vault conflicts")
	}

	return conflicts, nil
}

// InsertRemovalRecord records the managers' confirmation of a version that
// removes this node, and reports whether it did: false when the previous
// version has a record already.
func (r *VaultVersionRepo) InsertRemovalRecord(
	ctx context.Context,
	vaultID ids.VaultID,
	rec vault.RemovalRecord,
) (bool, error) {
	client := r.TxClient(ctx)

	affected, err := r.sql.VaultRemovalRecordInsert(ctx, client, sqlc.VaultRemovalRecordInsertParams{
		VaultID: vaultID.UUID(), PreviousVaultHash: rec.PreviousVaultHash,
		RemovingVaultHash: rec.RemovingVaultHash, RecordedAt: pgconv.Timestamptz(rec.RecordedAt),
	})
	if err != nil {
		return false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "recording removal record")
	}

	return affected == 1, nil
}

// DeleteRemovalRecord deletes the removal record that names removingHash.
func (r *VaultVersionRepo) DeleteRemovalRecord(
	ctx context.Context,
	vaultID ids.VaultID,
	removingHash string,
) (int64, error) {
	client := r.TxClient(ctx)

	affected, err := r.sql.VaultRemovalRecordDelete(ctx, client, sqlc.VaultRemovalRecordDeleteParams{
		VaultID: vaultID.UUID(), RemovingVaultHash: removingHash,
	})
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "deleting removal record")
	}

	return affected, nil
}

// InsertHashOnly records the node's own acceptance of a version it knows only
// by hash; one already recorded is left as it is.
func (r *VaultVersionRepo) InsertHashOnly(
	ctx context.Context,
	vaultID ids.VaultID,
	h vault.HashOnly,
	acceptance []byte,
	changedAt time.Time,
) error {
	client := r.TxClient(ctx)

	params, err := r.encoder.HashOnlyInsert(vaultID, h, acceptance, changedAt)
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "encoding acceptance known only by hash")
	}

	err = r.sql.VaultHashOnlyInsert(ctx, client, params)
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "recording acceptance known only by hash")
	}

	return nil
}

// SetHashOnlySequence fills the depth of a version known only by hash in one
// vault, once. A row of another vault with the same hash is left as it is.
func (r *VaultVersionRepo) SetHashOnlySequence(
	ctx context.Context, vaultID ids.VaultID, vaultHash string, sequence uint64,
) (int64, error) {
	client := r.TxClient(ctx)

	depth, err := r.encoder.Sequence(sequence)
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "encoding hash-only depth")
	}

	affected, err := r.sql.VaultHashOnlySetSequence(ctx, client, sqlc.VaultHashOnlySetSequenceParams{
		Sequence: pgconv.Int8(depth), VaultID: vaultID.UUID(), VaultHash: vaultHash,
	})
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "recording hash-only depth")
	}

	return affected, nil
}

// DeleteHashOnly deletes the acceptance of one version known only by hash.
func (r *VaultVersionRepo) DeleteHashOnly(ctx context.Context, vaultID ids.VaultID, vaultHash string) (int64, error) {
	client := r.TxClient(ctx)

	affected, err := r.sql.VaultHashOnlyDelete(ctx, client, sqlc.VaultHashOnlyDeleteParams{
		VaultID: vaultID.UUID(), VaultHash: vaultHash,
	})
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "deleting acceptance known only by hash")
	}

	return affected, nil
}

// DeleteHashOnlyAtDepth deletes every acceptance known only by hash at one
// depth of the vault except the one for except.
func (r *VaultVersionRepo) DeleteHashOnlyAtDepth(
	ctx context.Context,
	vaultID ids.VaultID,
	sequence uint64,
	except string,
) (int64, error) {
	client := r.TxClient(ctx)

	depth, err := r.encoder.Sequence(sequence)
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "encoding hash-only depth")
	}

	affected, err := r.sql.VaultHashOnlyDeleteAtDepth(ctx, client, sqlc.VaultHashOnlyDeleteAtDepthParams{
		VaultID: vaultID.UUID(), Sequence: pgconv.Int8(depth), Except: except,
	})
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "deleting acceptances known only by hash")
	}

	return affected, nil
}

// HoldLineage holds a verified lineage for a vault until the version it leads
// to arrives, replacing the one held for the vault, and keeps the newest
// vault.MaxHeldLineages, this one among them: the oldest received go.
// Writers of this bound are ordered by its own lock. While another unit holds
// the lineage already held for the vault (it is deleting it), nothing is held
// and the answer is ErrHeldLineageBusy: waiting for that unit under the bound
// lock could close a cycle with it.
func (r *VaultVersionRepo) HoldLineage(
	ctx context.Context,
	vaultID ids.VaultID,
	entries []artifacts.LineageEntry,
	changedAt time.Time,
) error {
	client := r.TxClient(ctx)

	err := lockBound(ctx, r.sql, client, heldLineageBoundLockKey)
	if err != nil {
		return err
	}

	// Under the bound lock the vault's own row is not waited for either.
	free, err := r.sql.VaultPendingLineageLockOwn(ctx, client, vaultID.UUID())
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "locking held lineage")
	}
	if !free.Valid || !free.Bool {
		return werr.Wrapf(ErrHeldLineageBusy, "holding lineage")
	}

	params, err := r.encoder.HeldLineage(vaultID, entries, changedAt)
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "encoding held lineage")
	}

	err = r.sql.VaultPendingLineageUpsert(ctx, client, params)
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "holding lineage")
	}

	_, err = r.sql.VaultPendingLineageEvict(ctx, client, sqlc.VaultPendingLineageEvictParams{
		Keep: vaultID.UUID(), Bound: vault.MaxHeldLineages,
	})
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "evicting held lineages")
	}

	return nil
}

// HeldLineage reads the lineage held for a vault.
func (r *VaultVersionRepo) HeldLineage(
	ctx context.Context,
	vaultID ids.VaultID,
) ([]artifacts.LineageEntry, bool, error) {
	row, found, err := lookup(r.sql.VaultPendingLineageFind(ctx, r.Client(ctx), vaultID.UUID()))
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "getting held lineage")
	}
	if !found {
		return nil, false, nil
	}

	entries, err := r.decoder.HeldLineage(row)
	if err != nil {
		return nil, false, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "decoding held lineage")
	}

	return entries, true, nil
}

// DropHeldLineage deletes the lineage held for a vault.
func (r *VaultVersionRepo) DropHeldLineage(ctx context.Context, vaultID ids.VaultID) (int64, error) {
	client := r.TxClient(ctx)

	affected, err := r.sql.VaultPendingLineageDelete(ctx, client, vaultID.UUID())
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "dropping held lineage")
	}

	return affected, nil
}

// loadRemembered reads what the node remembers about a vault beyond its
// versions and invitations: known and removed participants, conflicts,
// removal records and acceptances known only by hash.
func (r *VaultVersionRepo) loadRemembered(
	ctx context.Context,
	client sqlc.DBTX,
	vaultID ids.VaultID,
	memory *vault.Memory,
) error {
	known, err := r.sql.VaultKnownParticipantSelectByVault(ctx, client, vaultID.UUID())
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading known participants")
	}

	memory.Known, err = r.decoder.KnownParticipants(known)
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, ErrUndecodableMemory, err),
			"decoding known participants")
	}

	removed, err := r.sql.VaultRemovedParticipantSelectByVault(ctx, client, vaultID.UUID())
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading removed participants")
	}

	memory.Removed, err = r.decoder.RemovedParticipants(removed)
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, ErrUndecodableMemory, err),
			"decoding removed participants")
	}

	conflicts, err := r.sql.VaultConflictSelectByVault(ctx, client, vaultID.UUID())
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading vault conflicts")
	}

	memory.Conflicts, err = r.decoder.VaultConflicts(conflicts)
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, ErrUndecodableMemory, err),
			"decoding vault conflicts")
	}

	return r.loadDecisions(ctx, client, vaultID, memory)
}

// loadDecisions reads the managers' removal records and the node's
// acceptances known only by hash.
func (r *VaultVersionRepo) loadDecisions(
	ctx context.Context,
	client sqlc.DBTX,
	vaultID ids.VaultID,
	memory *vault.Memory,
) error {
	removals, err := r.sql.VaultRemovalRecordSelectByVault(ctx, client, vaultID.UUID())
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading removal records")
	}

	memory.Removals, err = r.decoder.RemovalRecords(removals)
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, ErrUndecodableMemory, err),
			"decoding removal records")
	}

	hashOnly, err := r.sql.VaultHashOnlySelectByVault(ctx, client, vaultID.UUID())
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "reading acceptances known only by hash")
	}

	memory.HashOnly, err = r.decoder.HashOnly(hashOnly)
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, ErrUndecodableMemory, err),
			"decoding acceptances known only by hash")
	}

	return nil
}
