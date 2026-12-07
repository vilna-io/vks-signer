package accountservice

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

const maxClosureReasonBytes = 256

// The two refusal texts of a control that names no valid account closure. They
// are recorded as the refusal reason, so they are plain text, not errors.
const (
	refusalManifestHashMalformed = "the manifest hash is malformed"
	refusalReasonMalformed       = "the closure reason is malformed"
)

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
// lock. A live ceremony may finish native work, but every persistence door
// rechecks this state before committing its outcome.
func (s *Lifecycle) Close(
	ctx context.Context,
	accountID ids.AccountID,
	manifestHash string,
	reason string,
) (Closure, error) {
	manifestHashRefusal := closureManifestHashRefusal(manifestHash)
	reasonRefusal := closureReasonRefusal(reason)

	var (
		result     Closure
		refusalErr error
	)

	err := s.manager.Do(ctx, func(ctx context.Context) error {
		var closeErr error
		result, closeErr = s.closeLocked(ctx, accountID, manifestHash, manifestHashRefusal, reason, reasonRefusal)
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
	reason string,
	reasonRefusal string,
) (Closure, error) {
	locked, err := s.accounts.GetLockByAccountID(ctx, accountID)
	if err != nil {
		return Closure{}, werr.Wrapf(err, "locking the account projection")
	}

	if locked == nil {
		return Closure{Outcome: ClosureUnknown, Account: nil}, nil
	}

	if manifestHashRefusal != "" {
		return Closure{}, s.refuseClose(ctx, locked, manifestHashRefusal)
	}
	if reasonRefusal != "" {
		return Closure{}, s.refuseClose(ctx, locked, reasonRefusal)
	}

	if locked.State.Active() {
		return Closure{}, s.refuseClose(ctx, locked, "the account is in state active")
	}

	if account.PrefixedHash(locked.AccountManifestHash) != manifestHash {
		return Closure{}, s.refuseClose(ctx, locked, "the control names another manifest")
	}

	if locked.Terminated() {
		return Closure{Outcome: ClosureAlreadyTerminal, Account: locked}, nil
	}

	err = s.retire(ctx, locked, reason)
	if err != nil {
		return Closure{}, err
	}

	return Closure{Outcome: ClosureRetired, Account: locked}, nil
}

func (s *Lifecycle) retire(ctx context.Context, locked *account.Account, reason string) error {
	now := s.now()
	closeErr := locked.Close(reason, now)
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

	_, err = s.materials.Abandon(ctx, locked.AccountID, now)
	if err != nil {
		return werr.Wrapf(err, "abandoning the account's pending material")
	}

	_, err = s.epochs.Close(ctx, locked.AccountID, reason, now)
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

// closureReasonRefusal protects the SQL and API boundary from Hub-controlled
// free text. The 256-byte ceiling is intentionally small: this is a stable
// failure code, not a diagnostic field, and valid values are preserved byte
// for byte. It is empty for an acceptable reason and the refusal text
// otherwise.
func closureReasonRefusal(value string) string {
	if value == "" || len(value) > maxClosureReasonBytes || !utf8.ValidString(value) {
		return refusalReasonMalformed
	}

	for _, character := range value {
		if unicode.IsControl(character) || unicode.In(character, unicode.Cf) {
			return refusalReasonMalformed
		}
	}

	return ""
}
