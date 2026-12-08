package accountservice_test

import (
	"context"
	"time"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// This file carries the package's shared ceremony doubles and no TestXxx of
// its own: it mirrors ceremonies.go, the source file that declares the ports
// every case stands on. The cases live beside the source file
// whose behaviour they pin — adoption_test.go, epoch_test.go, and the live
// files named for the same concerns.

type liveAccountsStub struct{}

//nolint:revive // Two booleans of different meaning; the port names them (created, vaultHeld).
func (*liveAccountsStub) Create(
	context.Context,
	*account.Account,
	*account.Epoch,
) (bool, bool, error) {
	panic("this test admits nothing")
}

func (*liveAccountsStub) GetByAccountID(context.Context, ids.AccountID) (*account.Account, bool, error) {
	panic("this test reads no unlocked account")
}

func (*liveAccountsStub) GetLockByAccountID(
	_ context.Context,
	accountID ids.AccountID,
) (*account.Account, bool, error) {
	return &account.Account{AccountID: accountID, State: account.StateProvisioning}, true, nil
}

func (*liveAccountsStub) UpdateProjection(context.Context, *account.Account) (int64, error) {
	panic("this test writes no projection")
}

// conflictingAttempts is the attempt table as a losing writer meets it: the
// insert matches nothing, and the read that would name the conflict does not
// answer.
type conflictingAttempts struct {
	readErr  error
	inserted bool
}

func (a *conflictingAttempts) Insert(context.Context, *account.Attempt) (bool, error) {
	a.inserted = true

	return false, nil
}

// GetByAttemptID answers the adoption's own reads and then fails.
//
// The reads before the insert are the conflict check and the one the insert
// follows; both find nothing, which is what sends this adoption to the insert
// at all. The read AFTER the insert is the one that would name the conflict.
func (a *conflictingAttempts) GetByAttemptID(context.Context, ids.AttemptID) (*account.Attempt, bool, error) {
	if a.inserted {
		return nil, false, a.readErr
	}

	return nil, false, nil
}

func (*conflictingAttempts) SelectOthersForKind(
	context.Context, ids.AccountID, int64, account.AttemptKind, ids.AttemptID,
) ([]*account.Attempt, error) {
	return nil, nil
}

func (*conflictingAttempts) GetLockByAttemptID(context.Context, ids.AttemptID) (*account.Attempt, bool, error) {
	panic("a refused adoption locks nothing")
}

func (*conflictingAttempts) UpdateOutcome(context.Context, *account.Attempt) (int64, error) {
	panic("a refused adoption records no outcome")
}

func (*conflictingAttempts) MarkNonTerminalNativeStateLost(context.Context, time.Time) (int64, error) {
	panic("a refused adoption reconciles nothing")
}

// repeatedDigit is a hash-shaped string of one repeated character, for a value
// nothing derives.
func repeatedDigit(digit byte) string {
	out := make([]byte, 64)
	for index := range out {
		out[index] = digit
	}

	return string(out)
}

type orderedAccounts struct{ events *[]string }

//nolint:revive // Two booleans of different meaning; the port names them (created, vaultHeld).
func (*orderedAccounts) Create(context.Context, *account.Account, *account.Epoch) (bool, bool, error) {
	panic("adoption admits nothing")
}

func (*orderedAccounts) GetByAccountID(context.Context, ids.AccountID) (*account.Account, bool, error) {
	panic("adoption reads no unlocked account")
}

func (a *orderedAccounts) GetLockByAccountID(
	_ context.Context,
	accountID ids.AccountID,
) (*account.Account, bool, error) {
	*a.events = append(*a.events, "lock")

	return &account.Account{AccountID: accountID, State: account.StateProvisioning}, true, nil
}

func (*orderedAccounts) UpdateProjection(context.Context, *account.Account) (int64, error) {
	panic("adoption updates no account")
}

type orderedAttempts struct {
	events *[]string
	stored *account.Attempt
}

func (a *orderedAttempts) Insert(_ context.Context, value *account.Attempt) (bool, error) {
	*a.events = append(*a.events, "insert")
	a.stored = value.Clone()

	return true, nil
}

func (a *orderedAttempts) GetByAttemptID(context.Context, ids.AttemptID) (*account.Attempt, bool, error) {
	return a.stored, a.stored != nil, nil
}

func (*orderedAttempts) GetLockByAttemptID(context.Context, ids.AttemptID) (*account.Attempt, bool, error) {
	panic("adoption locks no attempt")
}

func (*orderedAttempts) UpdateOutcome(context.Context, *account.Attempt) (int64, error) {
	panic("adoption writes no outcome")
}

func (*orderedAttempts) MarkNonTerminalNativeStateLost(context.Context, time.Time) (int64, error) {
	panic("adoption reconciles nothing")
}

func (*orderedAttempts) SelectOthersForKind(
	context.Context,
	ids.AccountID,
	int64,
	account.AttemptKind,
	ids.AttemptID,
) ([]*account.Attempt, error) {
	return nil, nil
}

// countingEpochs is the epoch table with a write counter: the same-state
// reconciliation must answer without touching it.
type countingEpochs struct {
	epoch   *account.Epoch
	updates int
}

func (*countingEpochs) Insert(context.Context, *account.Epoch) (bool, error) {
	panic("this test inserts no epoch")
}

func (*countingEpochs) GetByAccountIDAndKeyEpoch(
	context.Context, ids.AccountID, int64,
) (*account.Epoch, bool, error) {
	panic("this test reads no unlocked epoch")
}

func (e *countingEpochs) GetLockByAccountIDAndKeyEpoch(
	context.Context, ids.AccountID, int64,
) (*account.Epoch, bool, error) {
	return e.epoch, e.epoch != nil, nil
}

func (e *countingEpochs) UpdateState(context.Context, *account.Epoch) (int64, error) {
	e.updates++

	return 1, nil
}

func (*countingEpochs) QuarantineWithQuarantinedMaterial(context.Context, time.Time) (int64, error) {
	panic("this test quarantines nothing")
}

// liveAttempts is the attempt table holding two live attempts of one account
// epoch, so two outcomes can arrive for the same epoch in sequence.
type liveAttempts struct {
	attempts map[ids.AttemptID]*account.Attempt
	outcomes int
}

func newLiveAttempts(attempts ...*account.Attempt) *liveAttempts {
	live := &liveAttempts{attempts: make(map[ids.AttemptID]*account.Attempt, len(attempts))}
	for _, attempt := range attempts {
		live.attempts[attempt.AttemptID] = attempt
	}

	return live
}

func (*liveAttempts) Insert(context.Context, *account.Attempt) (bool, error) {
	panic("this test inserts no attempt")
}

func (a *liveAttempts) GetByAttemptID(_ context.Context, attemptID ids.AttemptID) (*account.Attempt, bool, error) {
	return a.attempts[attemptID], a.attempts[attemptID] != nil, nil
}

func (a *liveAttempts) GetLockByAttemptID(
	_ context.Context, attemptID ids.AttemptID,
) (*account.Attempt, bool, error) {
	return a.attempts[attemptID], a.attempts[attemptID] != nil, nil
}

func (a *liveAttempts) UpdateOutcome(context.Context, *account.Attempt) (int64, error) {
	a.outcomes++

	return 1, nil
}

func (*liveAttempts) MarkNonTerminalNativeStateLost(context.Context, time.Time) (int64, error) {
	panic("this test reconciles nothing")
}

func (*liveAttempts) SelectOthersForKind(
	context.Context, ids.AccountID, int64, account.AttemptKind, ids.AttemptID,
) ([]*account.Attempt, error) {
	return nil, nil
}

// silentAuditor takes the events the outcome path appends.
type silentAuditor struct{}

func (*silentAuditor) Append(
	context.Context, audit.Subject, audit.EventType, string, time.Time,
) (*audit.Event, error) {
	return &audit.Event{}, nil
}

func (*silentAuditor) AppendIfLatestDiffers(
	context.Context, audit.Subject, audit.EventType, string, time.Time,
) (*audit.Event, error) {
	return &audit.Event{}, nil
}
