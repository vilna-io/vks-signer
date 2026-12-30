package accountservice

import (
	"context"
	"errors"

	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// This file is one concern of the ceremony half: the ONE lock order every
// attempt mutation takes — the account row first, the attempt row second — and
// the attempt write that runs under it.
//
// The node-wide order these rows sit in is the vault row, the settings row,
// the account row, then the rows below an account (its attempts, its transfer
// tries and their leaf rows), then the account's acceptance row, then the
// audit chain. Accepting a certificate is the one ceremony unit that takes the
// vault row: it does so before the account row, and no unit here takes the
// vault row after an account row. The switch of an account to a later
// certificate (transferservice.Switches) takes the vault row, then the
// settings row when it may insert the account row, before the account row.
// The switch and the units here take the account row through the same lock,
// FOR NO KEY UPDATE, so they run one after the other, while an insert that
// references the account, the epoch or the key material, such as an audit
// event another unit files under the account while it holds the audit
// chain, does not wait for them.
//
// One exception to the audit chain coming last: the units that persist or
// activate key material append their audit event and take the epoch row
// lock afterwards. This adds no cycle, because no unit waits for the audit
// chain while it holds a lock on an epoch row that this one would wait for:
// only a holder of the account row lock takes the epoch row lock, the
// quarantine at shutdown updates epoch rows without the account row but
// takes no audit chain, and an insert that references the epoch takes a key
// share the lock leaves free.

// accountIsLive is the row-locking gate shared by every ceremony door. It is
// taken before an attempt insert, so adoption and Close serialize under READ
// COMMITTED instead of committing a fresh attempt after the account failed.
func (c *Ceremonies) accountIsLive(ctx context.Context, accountID ids.AccountID) error {
	locked, found, err := c.accounts.GetLockByAccountID(ctx, accountID)
	if err != nil {
		return werr.Wrapf(err, "locking the account projection")
	}
	if !found {
		return werr.Wrapf(errorz.AccountNotFound, "this signer never admitted account %s", accountID)
	}
	if locked.Terminated() {
		return werr.Wrapf(errorz.AccountStateInvalid, "account %s is terminal and runs no ceremony", accountID)
	}

	return nil
}

// existingAccountIsLive establishes the account-before-attempt order when the
// combined admission door already sees the account. A missing row is only a
// READ COMMITTED observation: if conflict settlement discovers an attempt
// committed afterwards, lockLiveAttempt re-enters the same order from that
// attempt's immutable AccountID before expiring it.
func (c *Ceremonies) existingAccountIsLive(ctx context.Context, accountID ids.AccountID) error {
	locked, found, err := c.accounts.GetLockByAccountID(ctx, accountID)
	if err != nil {
		return werr.Wrapf(err, "locking the existing account projection")
	}
	if !found {
		return nil
	}
	if locked.Terminated() {
		return werr.Wrapf(errorz.AccountStateInvalid, "account %s is terminal and founds no ceremony", accountID)
	}

	return nil
}

// readBackAttempt answers from the row, never from the candidate. A concurrent
// writer that won the insert put its own instants and state there, and
// answering with an in-memory copy would report a row nobody wrote.
func (c *Ceremonies) readBackAttempt(ctx context.Context, attemptID ids.AttemptID) (*account.Attempt, error) {
	persisted, found, err := c.attempts.GetByAttemptID(ctx, attemptID)
	if err != nil {
		return nil, werr.Wrapf(err, "reading back the adopted attempt")
	}

	if !found {
		return nil, werr.Wrapf(errorz.StorageFailure, "the adopted attempt stored no row")
	}

	return persisted, nil
}

// lockLiveAttempt takes the account row lock before the attempt row lock and
// answers in three ways, one
// per fact:
//
//   - the row is live: it comes back locked, and the caller moves it;
//   - the row is already TERMINAL: (nil, false, nil), because attempts are
//     monotonic-terminal and a terminal row is answered from what it recorded
//     rather than rewritten;
//   - there is NO SUCH ROW: ErrAttemptNotFound, which is a different fact
//     entirely — the Hub naming work this signer never adopted — and the
//     signing side answers it the same way.
//
// The distinction is what the (recorded, error) pair above it means: false
// with no error is "somebody else recorded it", and only an error is "there
// was nothing here".
func (c *Ceremonies) lockLiveAttempt(
	ctx context.Context,
	attemptID ids.AttemptID,
) (*account.Attempt, bool, error) {
	locked, _, err := c.lockAttemptUnderAccount(ctx, attemptID)
	if err != nil {
		return nil, false, err
	}

	if locked.State.Terminal() {
		return nil, false, nil
	}

	return locked, true, nil
}

// lockAttemptUnderAccount enforces one lock order for every attempt mutation.
// The first read supplies only the attempt's immutable AccountID; after the
// account is locked, the attempt is locked and re-read before any decision.
func (c *Ceremonies) lockAttemptUnderAccount(
	ctx context.Context,
	attemptID ids.AttemptID,
) (*account.Attempt, bool, error) {
	observed, found, err := c.attempts.GetByAttemptID(ctx, attemptID)
	if err != nil {
		return nil, false, werr.Wrapf(err, "reading the ceremony attempt before locking its account")
	}
	if !found {
		return nil, false, werr.Wrapf(
			errors.Join(errorz.AccountAttemptNotFound, account.ErrAttemptNotFound),
			"this signer has no attempt with that identifier",
		)
	}

	lockedAccount, found, err := c.accounts.GetLockByAccountID(ctx, observed.AccountID)
	if err != nil {
		return nil, false, werr.Wrapf(err, "locking the ceremony attempt's account projection")
	}
	if !found {
		return nil, false, werr.Wrapf(errorz.StorageFailure, "attempt %s has no account projection", attemptID)
	}

	locked, found, err := c.attempts.GetLockByAttemptID(ctx, attemptID)
	if err != nil {
		return nil, false, werr.Wrapf(err, "locking the ceremony attempt")
	}
	if !found || locked.AccountID != observed.AccountID {
		return nil, false, werr.Wrapf(
			errorz.StorageFailure,
			"attempt %s changed while its account was locked",
			attemptID,
		)
	}

	return locked, lockedAccount.Terminated(), nil
}

func (c *Ceremonies) write(ctx context.Context, value *account.Attempt) error {
	affected, err := c.attempts.UpdateOutcome(ctx, value)
	if err != nil {
		return werr.Wrapf(err, "updating the ceremony attempt")
	}

	if affected != 1 {
		return werr.Wrapf(errorz.StorageFailure, "the ceremony attempt update matched no row")
	}

	return nil
}
