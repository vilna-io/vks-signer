package accountservice

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"

	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// refusalManifestHashMalformed is the refusal text of a control that names no
// valid manifest hash. It is recorded as the refusal reason, so it is plain
// text, not an error.
const refusalManifestHashMalformed = "the manifest hash is malformed"

// ClosureOutcome is the local result of applying an AccountClosed control.
type ClosureOutcome uint8

const (
	ClosureRetired ClosureOutcome = iota + 1
	ClosureAlreadyTerminal
	ClosureUnknown
)

// Closure reports the account row when this signer knew it and the outcome
// when it did not.
type Closure struct {
	Outcome ClosureOutcome
	Account *account.Account
}

// Close applies the Hub's explicit terminal statement under the account row
// lock. It retires only a provisioning account of a key generation, the
// account row at key epoch zero; it refuses an active account and any row
// above key epoch zero, changing nothing, and leaves an account it already
// retired, or does not hold, as it is. A live ceremony may finish native work, but every persistence door
// rechecks this state before committing its outcome. The statement carries no
// reason: the account and its key epoch are closed under the node's own,
// account.ReasonAccountClosed.
func (s *Lifecycle) Close(
	ctx context.Context,
	accountID ids.AccountID,
	manifestHash string,
) (Closure, error) {
	manifestHashRefusal := closureManifestHashRefusal(manifestHash)

	var (
		result     Closure
		refusalErr error
	)

	err := s.manager.Do(ctx, func(ctx context.Context) error {
		var closeErr error
		result, closeErr = s.closeLocked(ctx, accountID, manifestHash, manifestHashRefusal)
		if errors.Is(closeErr, errorz.AccountStateInvalid) {
			refusalErr = closeErr

			return nil
		}

		return closeErr
	})
	if err != nil {
		return Closure{}, werr.Wrapf(err, "closing the account")
	}
	if refusalErr != nil {
		return Closure{}, werr.Wrapf(refusalErr, "closing the account")
	}

	return result, nil
}

func (s *Lifecycle) closeLocked(
	ctx context.Context,
	accountID ids.AccountID,
	manifestHash string,
	manifestHashRefusal string,
) (Closure, error) {
	locked, found, err := s.accounts.GetLockByAccountID(ctx, accountID)
	if err != nil {
		return Closure{}, werr.Wrapf(err, "locking the account projection")
	}

	if !found {
		return Closure{Outcome: ClosureUnknown, Account: nil}, nil
	}

	if manifestHashRefusal != "" {
		return Closure{}, s.refuseClose(ctx, locked, manifestHashRefusal)
	}

	if locked.State.Active() {
		return Closure{}, s.refuseClose(ctx, locked, "the account is in state active")
	}

	// A closure retires only an account of a key generation. A row above key
	// epoch zero is one this signer holds or is becoming a holder of through
	// a change of access, whatever its state: its shares and certificates are
	// not the closure's to end.
	if locked.KeyEpoch > 0 {
		return Closure{}, s.refuseClose(ctx, locked, "the account is held above key epoch zero")
	}

	if account.PrefixedHash(locked.AccountManifestHash) != manifestHash {
		return Closure{}, s.refuseClose(ctx, locked, "the control names another manifest")
	}

	if locked.Terminated() {
		return Closure{Outcome: ClosureAlreadyTerminal, Account: locked}, nil
	}

	err = s.retire(ctx, locked)
	if err != nil {
		return Closure{}, err
	}

	return Closure{Outcome: ClosureRetired, Account: locked}, nil
}

func (s *Lifecycle) retire(ctx context.Context, locked *account.Account) error {
	now := s.now()
	closeErr := locked.Close(account.ReasonAccountClosed, now)
	if closeErr != nil {
		return werr.Wrapf(closeErr, "retiring the account projection")
	}

	affected, err := s.accounts.UpdateProjection(ctx, locked)
	if err != nil {
		return werr.Wrapf(err, "retiring the account projection")
	}
	if affected != 1 {
		return werr.Wrapf(errorz.StorageFailure, "the account projection update matched no row")
	}

	// The share of a key generation stays pending until the final certificate
	// makes the account active, and an active account refuses closure: so the
	// pending share is erased even when the node signed its acceptance of the
	// first certificate, as no final made the account the node's to sign for.
	_, err = s.materials.DeletePending(ctx, locked.AccountID)
	if err != nil {
		return werr.Wrapf(err, "erasing the account's pending share")
	}

	_, err = s.epochs.Close(ctx, locked.AccountID, account.ReasonAccountClosed, now)
	if err != nil {
		return werr.Wrapf(err, "closing the account epoch")
	}

	_, err = s.auditor.Append(
		ctx,
		audit.AccountSubject(locked.AccountID),
		audit.EventTypeAccountClosed,
		account.PrefixedHash(locked.AccountManifestHash),
		now,
	)
	if err != nil {
		return werr.Wrapf(err, "recording the account closure")
	}

	return nil
}

func (s *Lifecycle) refuseClose(
	ctx context.Context,
	locked *account.Account,
	reason string,
) error {
	now := s.now()
	// The account row lock serializes the state this refusal observed. Every
	// account state transition appends its own account event, so an identical
	// latest event also means the state has not changed since that refusal.
	_, err := s.auditor.AppendIfLatestDiffers(
		ctx,
		audit.AccountSubject(locked.AccountID),
		audit.EventTypeAccountCloseRefused,
		account.PrefixedHash(locked.AccountManifestHash),
		now,
	)
	if err != nil {
		return werr.Wrapf(err, "recording the refused account closure")
	}

	return werr.Wrapf(errorz.AccountStateInvalid, "account %s closure refused: %s", locked.AccountID, reason)
}

// closureManifestHashRefusal is empty for a well-formed "sha256:<64 hex>" hash
// and the refusal text otherwise.
func closureManifestHashRefusal(value string) string {
	const (
		prefix              = "sha256:"
		hexDigitsPerByte    = 2
		encodedDigestLength = sha256.Size * hexDigitsPerByte
	)

	if len(value) != len(prefix)+encodedDigestLength || !strings.HasPrefix(value, prefix) {
		return refusalManifestHashMalformed
	}

	for _, digit := range value[len(prefix):] {
		if (digit < '0' || digit > '9') && (digit < 'a' || digit > 'f') {
			return refusalManifestHashMalformed
		}
	}

	return ""
}
