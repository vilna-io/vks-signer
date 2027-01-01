package transferservice

import (
	"context"
	"errors"
	"time"

	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// StoreChange stores what a finished run produced, or ends the run when the
// node's records moved away from it while it ran, and returns the run's row
// as the unit left it: the caller answers from that row, never from the
// outcome it brought.
//
// One unit, under the locks in the node's order: the vault row of the run's
// version, the account row, the run row, then every share row of the
// account; the audit chain is the last thing it writes. Under them it judges
// again:
//
//   - the run row must still be running: a run ended meanwhile (replaced by
//     a later admission, lost, expired) stores nothing and is returned as it
//     stands;
//   - the run's deadline must not have passed: else the run ends expired,
//     deadline_passed;
//   - the run's version must still be the node's current final version of
//     its vault, and still seat the node: else the run ends version_left;
//   - the base must still be the latest final certificate the node holds of
//     the account, and the run's key epoch above the key epoch of the node's
//     active share of it, if any: else the run ends superseded.
//
// Only then it stores: the run succeeded with the attestation as its
// response; the pending share, with the run that produced it and its own
// public part; the run's epoch row attested; and, last, material_persisted
// with the share's sealed hash and key_attestation_emitted with the hash of
// the response. A
// run that loses the judgement stores nothing of the new share: its end is
// written and recorded ceremony_failed, with the hash of its request.
//
// The account holds one pending share at most, and the table enforces it.
// The admission of this run erased the account's pending share and any later
// admission ends this run, so a share the insert meets is a disagreement of
// the node's records with themselves: the unit fails as a storage failure,
// nothing of it is written, and the run stays running for the caller.
func (t *Transfers) StoreChange(ctx context.Context, outcome transfer.ChangeOutcome) (*account.Attempt, error) {
	self, err := t.identity.Metadata(ctx)
	if err != nil {
		return nil, werr.Wrapf(err, "reading this signer's identity")
	}

	var stored *account.Attempt

	err = t.manager.DoOutermost(ctx, func(ctx context.Context) error {
		var storeErr error
		stored, storeErr = t.storeLocked(ctx, outcome, self.SignerID)

		return storeErr
	})
	if err != nil {
		return nil, werr.Wrapf(err, "storing the outcome of the change")
	}

	return stored, nil
}

// storeLocked is StoreChange's unit.
func (t *Transfers) storeLocked(
	ctx context.Context, outcome transfer.ChangeOutcome, self ids.SignerID,
) (*account.Attempt, error) {
	locked, err := t.lockOutcome(ctx, outcome)
	if err != nil {
		return nil, err
	}

	if locked.run.State != account.AttemptStateRunning {
		return locked.run, nil
	}

	now := t.now()

	// The run's deadline is the admitting frame's and is never extended: a
	// run judged at or after it ends expired, whatever it produced.
	if !now.Before(locked.run.ExpiresAt) {
		err = locked.run.Expire(now)
		if err != nil {
			return nil, werr.Wrapf(errors.Join(errorz.BackendFailure, err), "ending the run")
		}

		return locked.run, t.endRun(ctx, locked.run, now)
	}

	failure, err := t.judgeOutcome(ctx, outcome, locked, self)
	if err != nil {
		return nil, err
	}

	if failure != "" {
		err = locked.run.Fail(failure, now)
		if err != nil {
			return nil, werr.Wrapf(errors.Join(errorz.BackendFailure, err), "ending the run")
		}

		return locked.run, t.endRun(ctx, locked.run, now)
	}

	return locked.run, t.storeShare(ctx, outcome, locked.run, now)
}

// lockedOutcome is what the store unit locked: the run row and every share
// the node holds of the account.
type lockedOutcome struct {
	run    *account.Attempt
	shares []*account.Material
}

// lockOutcome takes the store unit's locks in the node's order: the vault
// row, the account row, the run row, the account's share rows.
func (t *Transfers) lockOutcome(ctx context.Context, outcome transfer.ChangeOutcome) (lockedOutcome, error) {
	var none lockedOutcome

	if outcome.Material == nil || outcome.Inputs.Manifest == nil || outcome.Inputs.Base == nil {
		return none, werr.Wrapf(errorz.BackendFailure, "a run's outcome without its share, manifest or base")
	}

	accountID := ids.AccountID(outcome.Inputs.Manifest.AccountID)

	err := t.lockRows(ctx, ids.VaultID(outcome.Inputs.NewVersion.VaultID), accountID)
	if err != nil {
		return none, err
	}

	run, found, err := t.runs.GetLockByAttemptID(ctx, outcome.AttemptID)
	if err != nil {
		return none, werr.Wrapf(err, "locking the run")
	}

	if !found || run.AccountID != accountID || run.Kind != account.AttemptKindChange {
		return none, werr.Wrapf(
			errorz.StorageFailure,
			"attempt %s holds no change run of the account",
			outcome.AttemptID,
		)
	}

	shares, err := t.shares.ListLock(ctx, accountID)
	if err != nil {
		return none, werr.Wrapf(err, "locking the shares of the account")
	}

	return lockedOutcome{run: run, shares: shares}, nil
}

// lockRows locks the vault row and the account row.
func (t *Transfers) lockRows(ctx context.Context, vaultID ids.VaultID, accountID ids.AccountID) error {
	_, found, err := t.vaults.GetLockByVaultID(ctx, vaultID)
	if err != nil {
		return werr.Wrapf(err, "locking the vault of the run")
	}

	if !found {
		return werr.Wrapf(errorz.StorageFailure, "the vault of the run has no row")
	}

	_, found, err = t.accounts.GetLockByAccountID(ctx, accountID)
	if err != nil {
		return werr.Wrapf(err, "locking the account of the run")
	}

	if !found {
		return werr.Wrapf(errorz.StorageFailure, "the account of the run has no row")
	}

	return nil
}

// judgeOutcome is the judgement under the store unit's locks: the failure
// the run ends with, or none when the outcome is stored.
func (t *Transfers) judgeOutcome(
	ctx context.Context, outcome transfer.ChangeOutcome, locked lockedOutcome, self ids.SignerID,
) (account.AttemptFailure, error) {
	memory, err := t.versions.LoadMemory(ctx, ids.VaultID(outcome.Inputs.NewVersion.VaultID))
	if err != nil {
		return "", werr.Wrapf(err, "reading the node's memory of the vault of the run")
	}

	current, understood := memory.CurrentFinal()
	if !understood || current.VaultHash != outcome.Inputs.NewVersion.Hash() {
		return account.AttemptFailureVersionLeft, nil
	}

	if _, seated := current.Manifest.SeatOf(self.UUID()); !seated {
		return account.AttemptFailureVersionLeft, nil
	}

	latest, err := t.baseIsLatest(ctx, locked.run.AccountID, outcome)
	if err != nil || !latest {
		return account.AttemptFailureSuperseded, err
	}

	for _, share := range locked.shares {
		if share.State == account.MaterialStateActive && share.KeyEpoch >= locked.run.KeyEpoch {
			return account.AttemptFailureSuperseded, nil
		}
	}

	return "", nil
}

// baseIsLatest reports whether the run's base is still the latest final
// certificate the node holds of the account.
func (t *Transfers) baseIsLatest(
	ctx context.Context, accountID ids.AccountID, outcome transfer.ChangeOutcome,
) (bool, error) {
	latest, found, err := t.certificates.LatestFinal(ctx, accountID)
	if err != nil {
		return false, werr.Wrapf(err, "reading the latest final certificate of the account")
	}

	base := outcome.Inputs.Base

	return found && latest.KeyEpoch >= 0 && uint64(latest.KeyEpoch) == base.KeyEpoch &&
		latest.CertificateHash == base.Hash(), nil
}

// storeShare writes a run's outcome in StoreChange's order: the run
// succeeded with its response, the pending share, the epoch row attested,
// then material_persisted and key_attestation_emitted.
func (t *Transfers) storeShare(
	ctx context.Context, outcome transfer.ChangeOutcome, run *account.Attempt, now time.Time,
) error {
	material, err := pendingShareOf(outcome, run)
	if err != nil {
		return err
	}

	response := outcome.Response.Encode()
	responseHash := artifact.Hash(response)

	err = run.Succeed(response, responseHash, now)
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.BackendFailure, err), "marking the run succeeded")
	}

	err = t.writeRun(ctx, run)
	if err != nil {
		return err
	}

	material.Persisted(now)

	inserted, err := t.shares.Insert(ctx, material)
	if err != nil {
		return werr.Wrapf(err, "inserting the pending share")
	}

	if !inserted {
		return werr.Wrapf(errorz.StorageFailure, "the key epoch of run %s holds a share already", run.AttemptID)
	}

	err = t.attestEpoch(ctx, run, now)
	if err != nil {
		return err
	}

	err = t.record(ctx, run, audit.EventTypeMaterialPersisted, material.SealedHash, now)
	if err != nil {
		return err
	}

	return t.record(ctx, run, audit.EventTypeKeyAttestationEmitted, responseHash, now)
}

// pendingShareOf is a copy of the outcome's share, which must be the pending
// share of the run.
func pendingShareOf(outcome transfer.ChangeOutcome, run *account.Attempt) (*account.Material, error) {
	material := outcome.Material.Clone()
	if material.AccountID != run.AccountID || material.KeyEpoch != run.KeyEpoch ||
		material.AttemptID != run.AttemptID || material.State != account.MaterialStatePending {
		return nil, werr.Wrapf(errorz.BackendFailure, "the share of the outcome is not the pending share of run %s",
			run.AttemptID)
	}

	return material, nil
}

// endRun writes the end the judgement under the locks gave the run, and
// records it as every other end of a run is recorded: ceremony_failed, with
// the hash of the run's request.
func (t *Transfers) endRun(ctx context.Context, run *account.Attempt, now time.Time) error {
	err := t.writeRun(ctx, run)
	if err != nil {
		return err
	}

	return t.record(ctx, run, audit.EventTypeCeremonyFailed, run.RequestHash, now)
}

// record appends one event of the run to the audit chain, under its account.
func (t *Transfers) record(
	ctx context.Context, run *account.Attempt, eventType audit.EventType, payloadHash string, now time.Time,
) error {
	_, err := t.auditor.Append(ctx, audit.AccountSubject(run.AccountID), eventType, payloadHash, now)
	if err != nil {
		return werr.Wrapf(err, "recording %s of the run", eventType)
	}

	return nil
}

// attestEpoch moves the run's epoch row to attested.
func (t *Transfers) attestEpoch(ctx context.Context, run *account.Attempt, now time.Time) error {
	epoch, found, err := t.epochs.GetLockByAccountIDAndKeyEpoch(ctx, run.AccountID, run.KeyEpoch)
	if err != nil {
		return werr.Wrapf(err, "locking the epoch of the run")
	}

	if !found {
		return werr.Wrapf(errorz.StorageFailure, "the run's key epoch has no epoch row")
	}

	moved, err := epoch.Advance(account.EpochStateAttested, now)
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "the epoch of the run refuses to be attested")
	}

	if !moved {
		return nil
	}

	affected, err := t.epochs.UpdateState(ctx, epoch)
	if err != nil {
		return werr.Wrapf(err, "attesting the epoch of the run")
	}

	if affected != 1 {
		return werr.Wrapf(errorz.StorageFailure, "the epoch of the run matched no row")
	}

	return nil
}

// writeRun stores the run's new state.
func (t *Transfers) writeRun(ctx context.Context, run *account.Attempt) error {
	affected, err := t.runs.UpdateOutcome(ctx, run)
	if err != nil {
		return werr.Wrapf(err, "updating the run")
	}

	if affected != 1 {
		return werr.Wrapf(errorz.StorageFailure, "the run's update matched no row")
	}

	return nil
}
