package accountservice_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/gokern/paging"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/app/accountservice"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

type closeHarness struct {
	service   *accountservice.Lifecycle
	accounts  *closeAccounts
	materials *closeMaterials
	epochs    *closeEpochs
	auditor   *admitAuditor
}

func newCloseHarness(stored *account.Account) *closeHarness {
	harness := &closeHarness{
		accounts:  &closeAccounts{stored: stored},
		materials: &closeMaterials{},
		epochs:    &closeEpochs{},
		auditor:   &admitAuditor{},
	}
	harness.service = accountservice.NewLifecycle(accountservice.LifecycleParams{
		Manager:   admitTestManager{},
		Accounts:  harness.accounts,
		Materials: harness.materials,
		Epochs:    harness.epochs,
		Auditor:   harness.auditor,
		Now:       liveNow,
	})

	return harness
}

func closeableAccount(t *testing.T) *account.Account {
	t.Helper()

	manifest := liveManifest(ids.AccountID(uuid.Must(uuid.NewV7())))
	stored, err := account.NewAccount(ids.VaultID(uuid.Must(uuid.NewV7())), manifest, liveNow())
	require.NoError(t, err)

	return stored
}

type closeAccounts struct {
	stored  *account.Account
	updates int
}

//nolint:revive // Two booleans of different meaning; the port names them (created, vaultHeld).
func (*closeAccounts) Create(context.Context, *account.Account, *account.Epoch) (bool, bool, error) {
	panic("close admits nothing")
}

func (a *closeAccounts) GetByAccountID(context.Context, ids.AccountID) (*account.Account, bool, error) {
	return a.stored, a.stored != nil, nil
}

func (a *closeAccounts) GetLockByAccountID(context.Context, ids.AccountID) (*account.Account, bool, error) {
	return a.stored, a.stored != nil, nil
}

func (a *closeAccounts) UpdateProjection(_ context.Context, value *account.Account) (int64, error) {
	a.stored = value.Clone()
	a.updates++

	return 1, nil
}

func (*closeAccounts) SelectAll(context.Context, paging.PagerSQL) ([]*account.Account, error) {
	panic("close lists nothing")
}

func (*closeAccounts) Count(context.Context) (int64, error) { panic("close counts nothing") }

func (*closeAccounts) CountNonterminal(context.Context) (int64, error) {
	panic("close counts nothing")
}

func (*closeAccounts) HasTransferState(context.Context, ids.AccountID) (bool, error) {
	panic("close admits nothing")
}

func (*closeAccounts) CountUnfinishedByVault(context.Context, ids.VaultID) (int64, error) {
	panic("close counts nothing")
}

type closeMaterials struct{ calls int }

func (m *closeMaterials) Abandon(context.Context, ids.AccountID, time.Time) (int64, error) {
	m.calls++

	return 1, nil
}

type closeEpochs struct {
	calls  int
	reason string
}

func (e *closeEpochs) Close(_ context.Context, _ ids.AccountID, reason string, _ time.Time) (int64, error) {
	e.calls++
	e.reason = reason

	return 1, nil
}

func TestCloseIsIdempotentOnFailed(t *testing.T) {
	t.Parallel()

	stored := closeableAccount(t)
	reason := "attempt_expired"
	stored.State = account.StateFailed
	stored.FailureCode = null.From(reason)
	harness := newCloseHarness(stored)

	closed, err := harness.service.Close(
		t.Context(), stored.AccountID, account.PrefixedHash(stored.AccountManifestHash), "ignored")
	require.NoError(t, err)
	require.Equal(t, accountservice.ClosureAlreadyTerminal, closed.Outcome)
	require.Equal(t, stored, closed.Account)
	require.Zero(t, harness.accounts.updates)
	require.Zero(t, harness.materials.calls)
	require.Zero(t, harness.epochs.calls)
	require.Empty(t, harness.auditor.events)
}

func TestCloseRefusesActiveAccount(t *testing.T) {
	t.Parallel()

	stored := closeableAccount(t)
	stored.State = account.StateActive
	harness := newCloseHarness(stored)

	_, err := harness.service.Close(
		t.Context(), stored.AccountID, account.PrefixedHash(stored.AccountManifestHash), "aborted")
	require.ErrorIs(t, err, errorz.AccountStateInvalid)
	require.Equal(t, account.StateActive, harness.accounts.stored.State)
	require.Zero(t, harness.accounts.updates)
	require.Len(t, harness.auditor.events, 1)
	require.Equal(t, audit.EventTypeAccountCloseRefused, harness.auditor.events[0].eventType)
}

func TestCloseIgnoresUnknownAccount(t *testing.T) {
	t.Parallel()

	harness := newCloseHarness(nil)
	accountID := ids.AccountID(uuid.Must(uuid.NewV7()))

	closed, err := harness.service.Close(t.Context(), accountID, "manifest", "aborted")
	require.NoError(t, err)
	require.Equal(t, accountservice.ClosureUnknown, closed.Outcome)
	require.Nil(t, closed.Account)
	require.Zero(t, harness.accounts.updates)
	require.Empty(t, harness.auditor.events)
}

func TestCloseRefusesManifestHashMismatch(t *testing.T) {
	t.Parallel()

	stored := closeableAccount(t)
	harness := newCloseHarness(stored)

	_, err := harness.service.Close(
		t.Context(), stored.AccountID, "sha256:"+repeatedDigit('0'), "aborted")
	require.ErrorIs(t, err, errorz.AccountStateInvalid)
	require.ErrorContains(t, err, "another manifest")
	require.Equal(t, account.StateProvisioning, harness.accounts.stored.State)
	require.Zero(t, harness.accounts.updates)
	require.Len(t, harness.auditor.events, 1)
	require.Equal(t, audit.EventTypeAccountCloseRefused, harness.auditor.events[0].eventType)
}

func TestCloseRefusesInvalidReasonBeforePersistence(t *testing.T) {
	t.Parallel()

	tests := map[string]string{
		"empty":         "",
		"NUL":           "account\x00closed",
		"control":       "account\nclosed",
		"format":        "account\u200eclosed",
		"invalid UTF-8": string([]byte{0xff}),
		"four MiB":      strings.Repeat("x", 4<<20),
	}

	for name, reason := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			stored := closeableAccount(t)
			harness := newCloseHarness(stored)

			_, err := harness.service.Close(
				t.Context(), stored.AccountID, account.PrefixedHash(stored.AccountManifestHash), reason)
			require.ErrorIs(t, err, errorz.AccountStateInvalid)
			require.ErrorContains(t, err, "closure reason is malformed")
			require.Zero(t, harness.accounts.updates)
			require.Zero(t, harness.materials.calls)
			require.Zero(t, harness.epochs.calls)
			require.Len(t, harness.auditor.events, 1, "an invalid reason was not audited exactly once")
			require.Equal(t, audit.EventTypeAccountCloseRefused, harness.auditor.events[0].eventType)
		})
	}
}

func TestCloseAcceptsAndPreservesAReasonOf256Bytes(t *testing.T) {
	t.Parallel()

	stored := closeableAccount(t)
	harness := newCloseHarness(stored)
	reason := strings.Repeat("x", 256)

	closed, err := harness.service.Close(
		t.Context(), stored.AccountID, account.PrefixedHash(stored.AccountManifestHash), reason)
	require.NoError(t, err)
	require.Equal(t, accountservice.ClosureRetired, closed.Outcome)
	require.Equal(t, reason, harness.accounts.stored.FailureCode.Val)
	require.Equal(t, reason, harness.epochs.reason)
}
