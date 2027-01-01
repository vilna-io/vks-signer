package transferservice

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// switchTo makes a final the account's state: the one step of a change of
// access that cannot be undone, since the shares below the final's key
// epoch are erased and the account signs only with the share the final
// records for the node from then on.
//
// Everything the switch rests on is established before anything is written.
// The judgement that decided it verified the final against its predecessor
// and found the node's own acceptance in it, and the share at the final's
// key epoch produced by the final's run, pending or accepted, with the own
// public share the final's attestation for the node's seat names. Before
// the unit the node also holds the final's key equal to the key of its row
// of the account (else final_invalid) and to the share's (else no_share),
// and opens the share under its own binding and reads the own public share
// out of it through the library: a share that does not open, or holds
// another own public share than the final's attestation for the node's
// seat, is refused no_share, and nothing is written or erased.
//
// The statement that the final is stored is signed outside the unit. The
// unit then takes its locks in the node's order: the vault row of the
// final's vault, the account row, the account's live change run, every
// share row of the account. Under them it judges the final again, and that
// judgement is the answer: a refusal, a statement stored meanwhile, a store
// (a greater final switched to meanwhile: this one is stored and not
// applied), or the switch to the same share the node opened, with the same
// keys; a switch to another share ends the unit with nothing written.
//
// The switch writes, in this order: the shares below the final's key epoch
// erased, the active one with them, before the share at the key epoch is
// made active, because the table holds one active share per account and
// checks it at each statement; the epochs below retired, the ones of runs
// the account never switched to with the active one, before the epoch at
// the key epoch is made active, for the same reason; the live change run
// ended superseded, since it reads a share the unit erases or a base that is
// not the latest once the unit commits; the account row moved onto the final, a holder new
// to the account leaving provisioning; the final's file and the statement
// on its row; the node's transactions bound to another key epoch closed;
// and last the audit chain: ceremony_failed for the run ended, then
// account_switched, once per account, key epoch and certificate. A share
// above the final's key epoch, one the node accepted for a later draft, is
// kept. The unit commits whole or not at all, so a failure at any statement
// leaves the previous state whole, its shares included.
//
// After the commit the caller stops the native work of the runs the unit
// ended; the answer is the statement read back from the stored row.
//
// A known limit: a signing attempt of the previous key epoch that opened its
// share before the unit committed holds that share in memory and may finish
// with it, within its own deadline; the unit leaves its signing transaction
// to it, and the unit that ends the attempt without success closes that
// transaction.
func (t *Transfers) switchTo(
	ctx context.Context, request finalRequest, first finalJudgement,
) (transfer.Final, error) {
	var none transfer.Final

	refused, err := t.checkSwitch(ctx, request, first)
	if err != nil {
		return none, err
	}

	if refused != "" {
		return refusedFinal(refused).answer(), nil
	}

	signed, err := t.signStored(ctx, request)
	if err != nil {
		return none, err
	}

	var taken transfer.Final

	err = t.manager.DoOutermost(ctx, func(ctx context.Context) error {
		var switchErr error
		taken, switchErr = t.switchLocked(ctx, request, first, signed)

		return switchErr
	})
	if err != nil {
		return none, werr.Wrapf(err, "switching to the final certificate")
	}

	return taken, nil
}

// checkSwitch establishes, before anything is written, that the node may
// switch to the share the judgement found: the keys of its row and share
// and the share opened under its own binding, read through the library.
func (t *Transfers) checkSwitch(
	ctx context.Context, request finalRequest, judged finalJudgement,
) (transfer.FinalReason, error) {
	refused := keysOfSwitch(request, judged)
	if refused != "" {
		return refused, nil
	}

	opened, err := t.shareReader.OwnPublicShare(ctx, judged.share)
	if errors.Is(err, mpc.ErrMaterialUnusable) {
		return transfer.FinalReasonNoShare, nil
	}

	if err != nil {
		return "", werr.Wrapf(err, "opening the share the final records for this node")
	}

	seat, _ := request.final.VaultManifest.SeatOf(request.self.SignerID.UUID())

	recorded := ownShareOfSeat(request.final, seat)
	if len(recorded) == 0 || !bytes.Equal(opened, recorded) {
		return transfer.FinalReasonNoShare, nil
	}

	return "", nil
}

// keysOfSwitch holds the final's key to the key of the node's row of the
// account and to the key of the share it switches to.
func keysOfSwitch(request finalRequest, judged finalJudgement) transfer.FinalReason {
	key := request.final.PublicKey

	switch {
	case len(key) == 0 || !bytes.Equal(judged.held.PublicKey, key):
		return transfer.FinalReasonFinalInvalid
	case !bytes.Equal(judged.share.PublicKey, key):
		return transfer.FinalReasonNoShare
	default:
		return ""
	}
}

// switchLocked is the switch's unit: the locks, the judgement under them
// and, for the switch it judged again, the writes.
func (t *Transfers) switchLocked(
	ctx context.Context, request finalRequest, first finalJudgement, signed artifact.Signed,
) (transfer.Final, error) {
	var none transfer.Final

	locks, err := t.lockSwitch(ctx, request.accountID, first.vaultID)
	if err != nil {
		return none, err
	}

	locked, err := t.judgeFinal(ctx, request)
	if err != nil {
		return none, err
	}

	switch {
	case locked.store:
		if locked.vaultID != first.vaultID {
			return none, werr.Wrap(errFinalVaultMoved)
		}

		return t.putFinal(ctx, request, locked, signed, t.now())
	case !locked.switching:
		return locked.answer(), nil
	case locked.vaultID != first.vaultID || !sameShare(first.share, locked.share):
		return none, werr.Wrap(errFinalMoved)
	}

	if refused := keysOfSwitch(request, locked); refused != "" {
		return refusedFinal(refused).answer(), nil
	}

	ended, err := t.writeSwitch(ctx, request, locked, locks.run, signed)
	if err != nil {
		return none, err
	}

	return t.readStored(ctx, request, ended)
}

// switchLocks is what the switch's unit locked beyond the vault and account
// rows: the account's live change run, nil when it has none.
type switchLocks struct {
	run *account.Attempt
}

// lockSwitch takes the switch's locks in the node's order: the vault row,
// the account row, the account's live change run, then every share row of
// the account.
func (t *Transfers) lockSwitch(
	ctx context.Context, accountID ids.AccountID, vaultID ids.VaultID,
) (switchLocks, error) {
	var locks switchLocks

	err := t.lockRows(ctx, vaultID, accountID)
	if err != nil {
		return locks, err
	}

	run, live, err := t.runs.GetLockLiveChange(ctx, accountID)
	if err != nil {
		return locks, werr.Wrapf(err, "locking the account's live change run")
	}

	if live {
		locks.run = run
	}

	_, err = t.shares.ListLock(ctx, accountID)
	if err != nil {
		return locks, werr.Wrapf(err, "locking the shares of the account")
	}

	return locks, nil
}

// sameShare reports whether the share the unit judged is the one opened
// before it: the same run's share at the same key epoch, sealed the same.
func sameShare(opened, locked *account.Material) bool {
	return opened.AccountID == locked.AccountID && opened.KeyEpoch == locked.KeyEpoch &&
		opened.AttemptID == locked.AttemptID && opened.SealedHash == locked.SealedHash
}

// writeSwitch writes the switch in switchTo's order and returns the runs it
// ended.
func (t *Transfers) writeSwitch(
	ctx context.Context, request finalRequest, locked finalJudgement, run *account.Attempt, signed artifact.Signed,
) ([]ids.AttemptID, error) {
	now := t.now()
	keyEpoch := int64(request.final.KeyEpoch)

	err := t.activateShare(ctx, locked.share, now)
	if err != nil {
		return nil, err
	}

	err = t.activateEpoch(ctx, request.accountID, keyEpoch, now)
	if err != nil {
		return nil, err
	}

	ended, err := t.endLiveRun(ctx, run, now)
	if err != nil {
		return nil, err
	}

	err = t.switchAccount(ctx, request, locked, now)
	if err != nil {
		return nil, err
	}

	err = t.writeFinal(ctx, request, locked.vaultID, signed, now)
	if err != nil {
		return nil, err
	}

	err = t.closeTransactions(ctx, request.accountID, keyEpoch, now)
	if err != nil {
		return nil, err
	}

	err = t.recordSwitch(ctx, request, run, now)
	if err != nil {
		return nil, err
	}

	return ended, nil
}

// activateShare erases every share of the account below the share's key
// epoch, then makes the share active.
func (t *Transfers) activateShare(ctx context.Context, share *account.Material, now time.Time) error {
	_, err := t.shares.DeleteBelow(ctx, share.AccountID, share.KeyEpoch)
	if err != nil {
		return werr.Wrapf(err, "erasing the shares below the switch")
	}

	active := share.Clone()

	err = active.Activate(now)
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "activating the share of the switch")
	}

	moved, err := t.shares.SetState(ctx, active.AccountID, active.KeyEpoch, active.State, now)
	if err != nil {
		return werr.Wrapf(err, "activating the share of the switch")
	}

	if moved != 1 {
		return werr.Wrapf(errorz.StorageFailure, "the share of the switch matched no row")
	}

	return nil
}

// activateEpoch retires every epoch of the account below keyEpoch that has
// not ended, then makes the epoch at keyEpoch active.
func (t *Transfers) activateEpoch(
	ctx context.Context, accountID ids.AccountID, keyEpoch int64, now time.Time,
) error {
	_, err := t.epochs.RetireBelow(ctx, accountID, keyEpoch, now)
	if err != nil {
		return werr.Wrapf(err, "retiring the epochs below the switch")
	}

	epoch, found, err := t.epochs.GetLockByAccountIDAndKeyEpoch(ctx, accountID, keyEpoch)
	if err != nil {
		return werr.Wrapf(err, "locking the epoch of the switch")
	}

	if !found {
		return werr.Wrapf(errorz.StorageFailure, "the key epoch of the switch has no epoch row")
	}

	moved, err := epoch.Advance(account.EpochStateActive, now)
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "the epoch of the switch refuses to be active")
	}

	if !moved {
		return nil
	}

	affected, err := t.epochs.UpdateState(ctx, epoch)
	if err != nil {
		return werr.Wrapf(err, "activating the epoch of the switch")
	}

	if affected != 1 {
		return werr.Wrapf(errorz.StorageFailure, "the epoch of the switch matched no row")
	}

	return nil
}

// endLiveRun ends the account's live change run, if any, superseded, and
// names it.
func (t *Transfers) endLiveRun(ctx context.Context, run *account.Attempt, now time.Time) ([]ids.AttemptID, error) {
	if run == nil {
		return nil, nil
	}

	err := run.Fail(account.AttemptFailureSuperseded, now)
	if err != nil {
		return nil, werr.Wrapf(errors.Join(errorz.StorageFailure, err), "ending the live change run")
	}

	err = t.writeRun(ctx, run)
	if err != nil {
		return nil, err
	}

	return []ids.AttemptID{run.AttemptID}, nil
}

// switchAccount moves the node's row of the account onto the final, from
// the key epoch and state the unit judged under its lock.
func (t *Transfers) switchAccount(
	ctx context.Context, request finalRequest, locked finalJudgement, now time.Time,
) error {
	final := request.final
	held := locked.held.Clone()
	expectedKeyEpoch, expectedState := held.KeyEpoch, held.State

	err := held.Switch(account.Projection{
		VaultID: locked.vaultID, Manifest: final.AccountManifest, PublicKey: final.PublicKey,
		Address: final.Address, CertificateHash: request.hash,
	}, now)
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "moving the account onto the final")
	}

	switched, err := t.accounts.Switch(ctx, held, expectedKeyEpoch, expectedState)
	if err != nil {
		return werr.Wrapf(err, "moving the account onto the final")
	}

	if switched != 1 {
		return werr.Wrapf(errorz.StorageFailure, "the account row moved under the switch's lock")
	}

	return nil
}

// closeTransactions closes the node's transactions of the account bound to
// another key epoch than keyEpoch that nothing signs once the unit commits:
// the undecided and approved ones, since a signing attempt of another key
// epoch fails before any share is opened, and the signing ones whose attempt
// ended without success, which no result reaches. A signing one whose attempt is
// live is left to it.
func (t *Transfers) closeTransactions(
	ctx context.Context, accountID ids.AccountID, keyEpoch int64, now time.Time,
) error {
	_, err := t.transactions.FailOfOtherEpochs(ctx, accountID, keyEpoch, transaction.ReasonKeyEpochChanged, now)
	if err != nil {
		return werr.Wrapf(err, "closing the account's transactions of other key epochs")
	}

	_, err = t.transactions.FailSigningOfOtherEpochs(ctx, accountID, keyEpoch, transaction.ReasonKeyEpochChanged, now)
	if err != nil {
		return werr.Wrapf(err, "closing the account's signing transactions of other key epochs")
	}

	return nil
}

// recordSwitch appends the switch's events to the audit chain, the last
// thing the unit writes: the run it ended, then the switch itself, whose
// payload is the hash of the final it switched to.
func (t *Transfers) recordSwitch(
	ctx context.Context, request finalRequest, run *account.Attempt, now time.Time,
) error {
	if run != nil {
		err := t.record(ctx, run, audit.EventTypeCeremonyFailed, run.RequestHash, now)
		if err != nil {
			return err
		}
	}

	_, err := t.auditor.AppendIfAbsent(ctx, audit.AccountSubject(request.accountID), audit.EventTypeAccountSwitched,
		request.hash, now)
	if err != nil {
		return werr.Wrapf(err, "recording the switch of the account")
	}

	return nil
}
