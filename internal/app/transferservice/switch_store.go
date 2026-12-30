package transferservice

import (
	"context"
	"errors"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	domainsigner "github.com/vilna-io/vks-signer/internal/domain/signer"
	"github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// lockedRows are the rows the switch's unit locks, each nil when the node
// holds none.
type lockedRows struct {
	held     *account.Account
	try      *transfer.Try
	restored *transfer.RestoredShare
	mark     *account.Acceptance
	// material is the source share as the unit reads it, for an active row.
	material *account.Material
}

// store is the unit that switches the account: it takes the vault row of
// the certificate's vault, judges again under its locks and writes the
// state.
func (s *Switches) store(
	ctx context.Context, look switchLook, resealed secret.Sealed, self domainsigner.Identity,
) (transfer.Switched, error) {
	var answer transfer.Switched

	err := inVaultUnit(ctx, s.manager, s.vaults, s.versions, vaultOf(look.certificate),
		func(ctx context.Context, memory vault.Memory) error {
			rows, err := s.lockRows(ctx, look)
			if err != nil {
				return err
			}

			decided, err := s.judgeLocked(ctx, look, &rows, memory, self)
			if err != nil || decided != nil {
				answer = switchedOr(decided)

				return err
			}

			answer, err = s.write(ctx, look, rows, resealed)

			return err
		})
	if err != nil {
		return transfer.Switched{}, werr.Wrapf(err, "switching the account")
	}

	return answer, nil
}

// lockRows takes the unit's locks after the vault row, in the node's order:
// the settings row when the first look saw no account row, since the unit
// may insert one; the account row FOR NO KEY UPDATE, which leaves free the
// key share an audit insert under the account takes; the try row; the
// restored share's row; the acceptance row.
func (s *Switches) lockRows(ctx context.Context, look switchLook) (lockedRows, error) {
	accountID := ids.AccountID(look.certificate.AccountID)

	if look.held == nil {
		_, _, err := s.settings.GetLockBySingleton(ctx)
		if err != nil {
			return lockedRows{}, werr.Wrapf(err, "locking the settings")
		}
	}

	var rows lockedRows

	held, found, err := s.accounts.GetLockByAccountID(ctx, accountID)
	if err != nil {
		return lockedRows{}, werr.Wrapf(err, "locking the account row")
	}

	if found {
		rows.held = held
	}

	err = s.lockLeaves(ctx, accountID, &rows)

	return rows, err
}

// lockLeaves locks, after the account row, the account's try row, its
// restored share's row and its acceptance row, in that order, into rows.
func (s *Switches) lockLeaves(ctx context.Context, accountID ids.AccountID, rows *lockedRows) error {
	try, found, err := s.tries.LockAccountTry(ctx, accountID)
	if err != nil {
		return werr.Wrapf(err, "locking the account's try")
	}

	if found {
		rows.try = try
	}

	restored, found, err := s.restores.LockRestored(ctx, accountID)
	if err != nil {
		return werr.Wrapf(err, "locking the account's restored share")
	}

	if found {
		rows.restored = restored
	}

	mark, found, err := s.acceptances.GetLock(ctx, accountID)
	if err != nil {
		return werr.Wrapf(err, "locking the account's acceptance")
	}

	if found {
		rows.mark = mark
	}

	return nil
}

// judgeLocked judges the certificate again on the rows the unit reads under
// its locks, in order: the certificate row of its key epoch, the account
// row as the first look read it, the history row of its key epoch, the
// node's standing in the vault, the source share as the reseal was made
// from it, and the acceptance row. Nil when the unit switches.
func (s *Switches) judgeLocked(
	ctx context.Context, look switchLook, rows *lockedRows, memory vault.Memory, self domainsigner.Identity,
) (*transfer.Switched, error) {
	certificate := look.certificate
	accountID := ids.AccountID(certificate.AccountID)

	if rows.held != nil {
		stored, err := s.storedAnswer(ctx, accountID, certificate)
		if err != nil || stored != nil {
			return stored, err
		}
	}

	if !sameAccountRow(look.held, rows.held) {
		notYet := switchSilent(transfer.SwitchOutcomeNotYet)

		return &notYet, nil
	}

	conflicting, err := s.historyConflicts(ctx, certificate)
	if err != nil || conflicting {
		refused := switchRefused(transfer.ReasonCertificateConflict)

		return &refused, err
	}

	return s.judgeLockedSource(ctx, look, rows, memory, self)
}

// judgeLockedSource goes on with the unit's judgement: the node's standing
// in the vault and the source share, which are not_yet when they moved,
// then the acceptance row.
func (s *Switches) judgeLockedSource(
	ctx context.Context, look switchLook, rows *lockedRows, memory vault.Memory, self domainsigner.Identity,
) (*transfer.Switched, error) {
	notYet := switchSilent(transfer.SwitchOutcomeNotYet)

	if _, standing := switchStanding(memory, look.certificate, self.SignerID); !standing {
		return &notYet, nil
	}

	same, err := s.sameSource(ctx, look.source, rows)
	if err != nil || !same {
		return &notYet, err
	}

	if markConflicts(rows.mark, look.certificate) {
		refused := switchRefused(transfer.ReasonCertificateConflict)

		return &refused, nil
	}

	return nil, nil //nolint:nilnil // the unit judged again that the account switches.
}

// sameAccountRow reports whether the account row the unit locked is the one
// the first look read: both absent, or the same state, key epoch and active
// certificate.
func sameAccountRow(looked, locked *account.Account) bool {
	if looked == nil || locked == nil {
		return looked == nil && locked == nil
	}

	return looked.State == locked.State && looked.KeyEpoch == locked.KeyEpoch &&
		looked.ActiveCertificateHash == locked.ActiveCertificateHash
}

// sameSource reports whether the source share is still the row the reseal
// was made from: the same state, key epoch and sealed hash. An active share
// is read again under the account row lock, which every writer of it holds;
// a restored share under its own row lock. The share read is kept in rows
// for the retirement.
func (s *Switches) sameSource(ctx context.Context, source switchSource, rows *lockedRows) (bool, error) {
	if restored := rows.restored; source.restored != nil {
		return restored != nil && restored.KeyEpoch == source.restored.KeyEpoch &&
			restored.Seat == source.restored.Seat && restored.Attested() &&
			artifact.Hash(restored.Sealed.Encode()) == source.sealedHash(), nil
	}

	material, found, err := s.materials.GetByAccountIDAndKeyEpoch(ctx, source.material.AccountID,
		source.material.KeyEpoch)
	if err != nil {
		return false, werr.Wrapf(err, "reading the account's share again")
	}

	if !found || material.State != source.material.State || material.SealedHash != source.material.SealedHash {
		return false, nil
	}

	rows.material = material

	return true, nil
}

// write stores the switch, once the unit judged it: the previous state
// retired, the new one written, the mark raised when lost, the history, the
// closure of the node's transactions of other key epochs, the try deleted
// unless the certificate is its base, a new holder's attested share
// deleted, and the event. The answer is the node's own acceptance.
func (s *Switches) write(
	ctx context.Context, look switchLook, rows lockedRows, resealed secret.Sealed,
) (transfer.Switched, error) {
	now := s.now()

	err := s.retire(ctx, rows, now)
	if err != nil {
		return transfer.Switched{}, err
	}

	acceptance, err := s.writeState(ctx, look, rows.held, resealed, now)
	if err != nil {
		return transfer.Switched{}, err
	}

	err = s.raise(ctx, look.certificate, rows.mark, acceptance, now)
	if err != nil {
		return transfer.Switched{}, err
	}

	err = s.afterSwitch(ctx, look, rows, now)
	if err != nil {
		return transfer.Switched{}, err
	}

	return switchAnswered(transfer.SwitchOutcomeSwitched, acceptance), nil
}

// retire ends the previous state before the new one is written, so that
// the account holds one active epoch and one active share at any time: a
// provisioning row's open epochs fail with the closure's code and its
// pending shares are abandoned, as the account's closure writes them; an
// active row's epoch and share are retired. Both are updates that change no
// key, and no row is locked FOR UPDATE.
func (s *Switches) retire(ctx context.Context, rows lockedRows, now time.Time) error {
	held := rows.held

	switch {
	case held == nil || held.State == account.StateFailed:
		return nil
	case held.State == account.StateProvisioning:
		_, err := s.epochs.Close(ctx, held.AccountID, transaction.ReasonKeyEpochChanged, now)
		if err != nil {
			return werr.Wrapf(err, "closing the epochs of the abandoned key generation")
		}

		_, err = s.materials.Abandon(ctx, held.AccountID, now)
		if err != nil {
			return werr.Wrapf(err, "abandoning the shares of the abandoned key generation")
		}

		return nil
	default:
		return s.retireActive(ctx, held, rows.material, now)
	}
}

// retireActive retires the active row's epoch and share at its key epoch.
func (s *Switches) retireActive(
	ctx context.Context, held *account.Account, material *account.Material, now time.Time,
) error {
	epoch, found, err := s.epochs.GetByAccountIDAndKeyEpoch(ctx, held.AccountID, held.KeyEpoch)
	if err != nil {
		return werr.Wrapf(err, "reading the account's epoch")
	}

	if !found {
		return werr.Wrapf(errorz.StorageFailure, "an active account holds no epoch at its key epoch")
	}

	err = epoch.Retire(now)
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "retiring the account's epoch")
	}

	affected, err := s.epochs.UpdateState(ctx, epoch)
	if err != nil || affected != 1 {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "retiring the account's epoch")
	}

	retired := material.Clone()

	err = retired.Retire(now)
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "retiring the account's share")
	}

	affected, err = s.materials.UpdateState(ctx, retired)
	if err != nil || affected != 1 {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "retiring the account's share")
	}

	return nil
}

// writeState writes the certificate's state: a new holder's account row
// inserted active, the epoch, the share sealed again and the certificate
// row of the certificate's key epoch, then a row that existed rewritten in
// place. It is the node's own acceptance, encoded as the node stores one.
func (s *Switches) writeState(
	ctx context.Context, look switchLook, held *account.Account, resealed secret.Sealed, now time.Time,
) ([]byte, error) {
	certificate := look.certificate
	accountID := ids.AccountID(certificate.AccountID)
	projection := account.Projection{
		VaultID: vaultOf(certificate), Manifest: certificate.AccountManifest, PublicKey: certificate.PublicKey,
		Address: certificate.Address, CertificateHash: certificate.Hash(),
	}

	if held == nil {
		err := s.insertAccount(ctx, projection, now)
		if err != nil {
			return nil, err
		}
	}

	err := s.insertEpoch(ctx, accountID, int64(certificate.KeyEpoch), now)
	if err != nil {
		return nil, err
	}

	err = s.insertMaterial(ctx, look, resealed, now)
	if err != nil {
		return nil, err
	}

	acceptance := artifact.Signed{Canonical: look.own.Canonical(), IdentitySignature: look.own.IdentitySignature}.
		Encode()

	inserted, err := s.certificates.Insert(ctx, &account.Certificate{
		AccountID: accountID, KeyEpoch: int64(certificate.KeyEpoch), CertificateBytes: certificate.Canonical(),
		CertificateHash: certificate.Hash(), AcceptanceBytes: acceptance, AcceptanceHash: artifact.Hash(acceptance),
		CreatedAt: now, UpdatedAt: now,
	})
	if err != nil {
		return nil, werr.Wrapf(err, "inserting the account's certificate")
	}

	if !inserted {
		return nil, werr.Wrapf(errorz.StorageFailure, "a certificate row the unit judged absent was not inserted")
	}

	if held != nil {
		err = s.rewrite(ctx, held, projection, now)
		if err != nil {
			return nil, err
		}
	}

	return acceptance, nil
}

// insertAccount inserts a seat's new holder's account row active on the
// projection. The unit holds the vault row and the settings row and found
// no account row under them, so the insert stores one.
func (s *Switches) insertAccount(ctx context.Context, projection account.Projection, now time.Time) error {
	row, err := account.NewAccount(projection.VaultID, projection.Manifest, now)
	if err != nil {
		return werr.Wrapf(err, "building the account row")
	}

	err = row.Switch(projection, now)
	if err != nil {
		return werr.Wrapf(err, "building the account row")
	}

	inserted, err := s.accounts.InsertActive(ctx, row)
	if err != nil {
		return werr.Wrapf(err, "inserting the account row")
	}

	if !inserted {
		return werr.Wrapf(errorz.StorageFailure, "an account row the unit's lock showed absent exists")
	}

	return nil
}

// insertEpoch inserts the active epoch of keyEpoch.
func (s *Switches) insertEpoch(ctx context.Context, accountID ids.AccountID, keyEpoch int64, now time.Time) error {
	epoch, err := account.NewEpoch(accountID, keyEpoch, now)
	if err != nil {
		return werr.Wrapf(err, "building the account's epoch")
	}

	_, err = epoch.Advance(account.EpochStateActive, now)
	if err != nil {
		return werr.Wrapf(err, "building the account's epoch")
	}

	inserted, err := s.epochs.Insert(ctx, epoch)
	if err != nil {
		return werr.Wrapf(err, "inserting the account's epoch")
	}

	if !inserted {
		// The insert stores nothing on any conflict: an epoch at the key
		// epoch, or another active epoch of the account, is stored.
		return werr.Wrapf(errorz.StorageFailure,
			"the account holds an epoch at the certificate's key epoch or another active one")
	}

	return nil
}

// insertMaterial inserts, active at the certificate's key epoch, the share
// the custodian sealed again for that key epoch, stored beside the
// certificate's public key with the source's suite and backend version.
func (s *Switches) insertMaterial(ctx context.Context, look switchLook, resealed secret.Sealed, now time.Time) error {
	encoded := resealed.Encode()

	material, err := account.NewMaterial(account.MaterialParams{
		AccountID: ids.AccountID(look.certificate.AccountID), KeyEpoch: int64(look.certificate.KeyEpoch),
		PublicKey: look.certificate.PublicKey, Suite: look.source.suite(),
		BackendVersion: look.source.backendVersion(), SealedBytes: encoded, SealedHash: artifact.Hash(encoded),
	}, now)
	if err != nil {
		return werr.Wrapf(err, "building the account's share")
	}

	err = material.Activate(now)
	if err != nil {
		return werr.Wrapf(err, "building the account's share")
	}

	inserted, err := s.materials.Insert(ctx, material)
	if err != nil {
		return werr.Wrapf(err, "inserting the account's share")
	}

	if !inserted {
		// The insert stores nothing on any conflict: a share at the key
		// epoch, or another active share of the account, is stored.
		return werr.Wrapf(errorz.StorageFailure,
			"the account holds a share at the certificate's key epoch or another active one")
	}

	return nil
}

// rewrite rewrites an account row that existed onto the projection, from
// the state and key epoch the unit locked it in: a provisioning or failed
// row in place, an active one at a greater key epoch.
func (s *Switches) rewrite(
	ctx context.Context, held *account.Account, projection account.Projection, now time.Time,
) error {
	moved := held.Clone()

	err := moved.Switch(projection, now)
	if err != nil {
		return werr.Wrapf(errors.Join(errorz.StorageFailure, err), "moving the account row")
	}

	affected, err := s.accounts.Switch(ctx, moved, held.KeyEpoch, held.State)
	if err != nil {
		return werr.Wrapf(err, "moving the account row")
	}

	if affected != 1 {
		return werr.Wrapf(errorz.StorageFailure, "the account row the unit locked was not moved")
	}

	return nil
}

// raise raises the account's acceptance row to the node's own acceptance in
// the certificate when the locked row is below the certificate's key epoch
// or absent; a row at or above it stays.
func (s *Switches) raise(
	ctx context.Context, certificate *artifacts.AccountCertificate, mark *account.Acceptance, acceptance []byte,
	now time.Time,
) error {
	if mark != nil && mark.KeyEpoch >= certificate.KeyEpoch {
		return nil
	}

	raised, err := s.acceptances.Raise(ctx, account.Acceptance{
		AccountID: ids.AccountID(certificate.AccountID), VaultID: vaultOf(certificate), KeyEpoch: certificate.KeyEpoch,
		CertificateHash: certificate.Hash(), Bytes: acceptance, Hash: artifact.Hash(acceptance), AcceptedAt: now,
	})
	if err != nil {
		return werr.Wrapf(err, "raising the account's acceptance")
	}

	if !raised {
		return werr.Wrapf(errorz.StorageFailure, "an acceptance row the unit locked below the key epoch was not raised")
	}

	return nil
}

// afterSwitch writes what follows the state in the switch's unit: the
// certificate in the history, the closure of the node's own transactions
// of other key epochs, the try deleted unless the certificate is its base,
// a new holder's attested share deleted, and the event.
func (s *Switches) afterSwitch(ctx context.Context, look switchLook, rows lockedRows, now time.Time) error {
	certificate := look.certificate
	accountID := ids.AccountID(certificate.AccountID)
	hash := certificate.Hash()

	_, err := s.histories.Put(ctx, transfer.History{
		AccountID: accountID, KeyEpoch: certificate.KeyEpoch, VaultID: vaultOf(certificate),
		VaultHash: certificate.VaultHash, CertificateHash: hash, File: certificate.EncodeFile(), StoredAt: now,
	})
	if err != nil {
		return werr.Wrapf(err, "keeping the certificate in the history")
	}

	err = s.closeTransactions(ctx, accountID, int64(certificate.KeyEpoch), now)
	if err != nil {
		return err
	}

	err = s.deleteSources(ctx, look, rows)
	if err != nil {
		return err
	}

	_, err = s.auditor.AppendIfAbsent(ctx, audit.AccountInVault(vaultOf(certificate), accountID),
		audit.EventTypeAccountSwitched, SwitchedKey(accountID, certificate.KeyEpoch, hash), now)
	if err != nil {
		return werr.Wrapf(err, "recording the switch")
	}

	return nil
}

// deleteSources deletes what the account's state no longer needs: its try,
// unless the certificate is the try's base, with the rows that hang off it,
// and a new holder's attested share, which the switch sealed again as the
// account's share. Nothing else of the previous state is deleted.
func (s *Switches) deleteSources(ctx context.Context, look switchLook, rows lockedRows) error {
	accountID := ids.AccountID(look.certificate.AccountID)

	if rows.try != nil && rows.try.BaseCertificateHash != look.certificate.Hash() {
		err := s.tries.DeleteTry(ctx, accountID, rows.try.KeyEpoch)
		if err != nil {
			return werr.Wrapf(err, "deleting the account's try")
		}
	}

	if look.source.restored == nil {
		return nil
	}

	consumed, err := s.restores.Consume(ctx, accountID, look.source.sealedHash())
	if err != nil {
		return werr.Wrapf(err, "deleting the share sealed again")
	}

	if !consumed {
		return werr.Wrapf(errorz.StorageFailure, "the share the unit locked was not deleted")
	}

	return nil
}

// closeTransactions closes the node's own transactions of the account
// bound to another key epoch than keyEpoch that can no longer sign: the
// undecided and approved ones, since a signing attempt of another key epoch
// fails before any share is opened, and the signing ones whose attempt
// ended without success, which no result reaches. A signing one whose
// attempt is live is left to it.
func (s *Switches) closeTransactions(
	ctx context.Context, accountID ids.AccountID, keyEpoch int64, now time.Time,
) error {
	_, err := s.transactions.FailOfOtherEpochs(ctx, accountID, keyEpoch, transaction.ReasonKeyEpochChanged, now)
	if err != nil {
		return werr.Wrapf(err, "closing the account's transactions of other key epochs")
	}

	_, err = s.transactions.FailSigningOfOtherEpochs(ctx, accountID, keyEpoch, transaction.ReasonKeyEpochChanged, now)
	if err != nil {
		return werr.Wrapf(err, "closing the account's signing transactions of other key epochs")
	}

	return nil
}
