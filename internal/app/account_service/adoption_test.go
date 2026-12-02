package account_service_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	accountservice "github.com/vilna-io/vks-signer/internal/app/account_service"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// A conflict whose row cannot be read is not reported as identifier reuse.
//
// The storage layer answers every unique violation with one sentinel, and only
// the read that follows tells the two apart: an identifier already carrying
// other bytes, or another attempt holding the epoch's one live slot. When that
// read itself fails, neither has been established — and the sentinel must not
// travel, because the caller writes a security event into the audit chain for
// it and refuses work the Hub is entitled to retry.
func TestAConflictWhoseRowCannotBeReadIsNotIdentifierReuse(t *testing.T) {
	t.Parallel()

	// The forms are the ones the attempt table's own adapter raises: a lost
	// insert race carries the registry's classification beside the domain
	// sentinel, and a failed read carries a plain storage failure.
	attempts := &conflictingAttempts{
		conflict: fmt.Errorf("ceremony attempt identity conflicts with persisted input: %w: %w",
			errorz.AccountAttemptConflict, account.ErrAttemptConflict),
		readErr:  fmt.Errorf("the read did not answer: %w", errorz.StorageFailure),
		inserted: false,
	}

	ceremonies := accountservice.NewCeremonies(accountservice.CeremoniesDependencies{
		Manager:      &accountListTestManager{},
		Accounts:     &liveAccountsStub{},
		Epochs:       nil,
		Attempts:     attempts,
		Materials:    nil,
		Certificates: nil,
		Auditor:      nil,
		Identity:     nil,
		Now:          func() time.Time { return time.Date(2026, time.September, 2, 10, 0, 0, 0, time.UTC) },
	})

	_, err := ceremonies.Adopt(t.Context(), accountservice.Adoption{
		AttemptID:    ids.AttemptIDFromUUID(uuid.MustParse("7c111111-0000-4000-8000-000000000001")),
		AccountID:    ids.AccountIDFromUUID(uuid.MustParse("7c222222-0000-4000-8000-000000000002")),
		KeyEpoch:     0,
		Kind:         account.AttemptKindDKG,
		RequestBytes: []byte("the manifest this attempt runs over"),
		RequestHash:  "sha256:" + repeatedDigit('b'),
		ExpiresAt:    time.Date(2026, time.September, 2, 11, 0, 0, 0, time.UTC),
		LiveDeadline: nil,
		ParentExpiry: time.Date(2026, time.September, 2, 12, 0, 0, 0, time.UTC),
	})

	require.Error(t, err)
	require.NotErrorIs(t, err, account.ErrAttemptConflict,
		"a conflict nobody could read was reported as identifier reuse")

	require.ErrorIs(t, err, errorz.StorageFailure,
		"a storage fault must keep its own classification, not borrow one")
}

func TestAdoptionTakesAccountRowLockBeforeInsert(t *testing.T) {
	t.Parallel()

	events := make([]string, 0, 3)
	accounts := &orderedAccounts{events: &events}
	attempts := &orderedAttempts{events: &events}
	ceremonies := accountservice.NewCeremonies(accountservice.CeremoniesDependencies{
		Manager:  &accountListTestManager{},
		Accounts: accounts,
		Attempts: attempts,
		Auditor:  &admitAuditor{},
		Now:      liveNow,
	})

	_, err := ceremonies.Adopt(t.Context(), accountservice.Adoption{
		AttemptID:    ids.AttemptIDFromUUID(uuid.Must(uuid.NewV7())),
		AccountID:    ids.AccountIDFromUUID(uuid.Must(uuid.NewV7())),
		KeyEpoch:     0,
		Kind:         account.AttemptKindDKG,
		RequestBytes: []byte("request"),
		RequestHash:  "sha256:" + repeatedDigit('a'),
		ExpiresAt:    liveNow().Add(time.Hour),
		ParentExpiry: liveNow().Add(2 * time.Hour),
	})
	require.NoError(t, err)

	lockIndex, insertIndex := -1, -1
	for index, event := range events {
		switch event {
		case "lock":
			if lockIndex == -1 {
				lockIndex = index
			}
		case "insert":
			insertIndex = index
		default:
		}
	}
	require.NotEqual(t, -1, lockIndex, "adoption never locked the account row")
	require.NotEqual(t, -1, insertIndex, "adoption never inserted the attempt")
	require.Less(t, lockIndex, insertIndex, "attempt insertion happened before the account row lock")
}
