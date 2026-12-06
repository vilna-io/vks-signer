package postgres

import (
	"context"
	"errors"
	"time"

	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/errorz"
)

// Restart reconciliation terminates attempts whose native state was lost and
// quarantines uncommitted shares. Bulk updates run in one transaction before
// readiness, so a crash cannot leave only part of the database reconciled.

// MarkNonTerminalNativeStateLost moves every pending or running attempt to
// native_state_lost, reporting how many it moved.
func (r *CeremonyAttemptRepo) MarkNonTerminalNativeStateLost(
	ctx context.Context,
	endedAt time.Time,
) (int64, error) {
	client, err := r.database.transactionClient(ctx)
	if err != nil {
		return 0, err
	}

	affected, err := r.sql.CeremonyAttemptMarkNonTerminalNativeStateLost(ctx, client, encodeTimestamp(endedAt))
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "marking non-terminal ceremony attempts lost")
	}

	return affected, nil
}

// QuarantinePending moves every pending share to quarantined. Uncertain or
// partial key material is quarantined and never activated.
func (r *MaterialRepo) QuarantinePending(ctx context.Context, updatedAt time.Time) (int64, error) {
	client, err := r.database.transactionClient(ctx)
	if err != nil {
		return 0, err
	}

	affected, err := r.sql.KeyMaterialQuarantinePending(ctx, client, encodeTimestamp(updatedAt))
	if err != nil {
		return 0, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "quarantining pending key material")
	}

	return affected, nil
}

// QuarantineWithQuarantinedMaterial moves every still-live epoch whose share
// has just been quarantined to quarantined as well. It is a second statement
// rather than a join in the first because the epoch follows the material: an
// epoch is quarantined BECAUSE its share is, and running them the other way
// round would quarantine epochs whose material is still sound.
func (r *EpochRepo) QuarantineWithQuarantinedMaterial(
	ctx context.Context,
	updatedAt time.Time,
) (int64, error) {
	client, err := r.database.transactionClient(ctx)
	if err != nil {
		return 0, err
	}

	affected, err := r.sql.AccountEpochQuarantineWithQuarantinedMaterial(ctx, client, encodeTimestamp(updatedAt))
	if err != nil {
		return 0, werr.Wrapf(
			errors.Join(errorz.StorageFailure, err),
			"quarantining epochs whose material was quarantined",
		)
	}

	return affected, nil
}
