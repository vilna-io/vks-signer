package account_service_test

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	accountservice "github.com/vilna-io/vks-signer/internal/app/account_service"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// A second outcome naming the epoch state the epoch already holds must not
// rewrite the row: the Hub re-announces the same outcome on every
// reconciliation pass (connect and the five-second tick), and the first write
// already did the work. The domain answers moved=false for the self-move, and
// moveEpoch returns before the store is asked.
func TestAMoveTheEpochAlreadySatisfiesWritesNothing(t *testing.T) {
	t.Parallel()

	accountID := ids.AccountIDFromUUID(uuid.MustParse("7c333333-0000-4000-8000-000000000003"))
	first := ids.AttemptIDFromUUID(uuid.MustParse("7c444444-0000-4000-8000-000000000004"))
	second := ids.AttemptIDFromUUID(uuid.MustParse("7c555555-0000-4000-8000-000000000005"))
	now := func() time.Time { return time.Date(2026, time.September, 10, 12, 0, 0, 0, time.UTC) }

	epochs := &countingEpochs{epoch: &account.Epoch{
		AccountID: accountID, KeyEpoch: 0, State: account.EpochStatePreparing,
	}}
	attempts := newLiveAttempts(
		&account.Attempt{AttemptID: first, AccountID: accountID, KeyEpoch: 0,
			Kind: account.AttemptKindDKG, State: account.AttemptStateRunning},
		&account.Attempt{AttemptID: second, AccountID: accountID, KeyEpoch: 0,
			Kind: account.AttemptKindDKG, State: account.AttemptStateRunning},
	)

	ceremonies := accountservice.NewCeremonies(accountservice.CeremoniesDependencies{
		Manager:      &accountListTestManager{},
		Accounts:     &liveAccountsStub{},
		Epochs:       epochs,
		Attempts:     attempts,
		Materials:    nil,
		Certificates: nil,
		Auditor:      &silentAuditor{},
		Identity:     nil,
		Now:          now,
	})

	outcome := func(attemptID ids.AttemptID) accountservice.Outcome {
		return accountservice.Outcome{
			AttemptID: attemptID,
			Response: artifact.Response{
				Canonical: []byte("attestation"), IdentitySignature: []byte("signature"),
			},
			Material:   nil,
			EpochState: account.EpochStateAttested,
			AuditEvent: audit.EventCeremonySucceeded,
		}
	}

	_, err := ceremonies.Succeed(t.Context(), outcome(first))
	require.NoError(t, err)
	require.Equal(t, 1, epochs.updates, "the first move wrote the epoch")

	_, err = ceremonies.Succeed(t.Context(), outcome(second))
	require.NoError(t, err)

	require.Equal(t, 1, epochs.updates,
		"the re-announced outcome rewrote an epoch that already held the state")
	require.Equal(t, account.EpochStateAttested, epochs.epoch.State)
	require.Equal(t, 2, attempts.outcomes,
		"both attempt rows were recorded; only the epoch write was skipped")
}
