package accountservice_test

import (
	"context"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/app/accountservice"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/factories/faketransaction"
)

// A restart has no native MPC state. Every locally non-terminal attempt is
// marked lost and every pending share is quarantined, in one transaction,
// before this signer answers anything.
func TestReconcileMarksLiveAttemptsLostAndQuarantinesPendingMaterial(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)
	seeded := live.seedAccount(t)

	pending := live.seedAttempt(t, seeded, account.AttemptKindDKG, account.AttemptStatePending)
	running := live.seedAttempt(t, seeded, account.AttemptKindActivation, account.AttemptStateRunning)
	live.seedMaterial(t, seeded)

	require.NoError(t, live.ceremonies.ReconcileNativeState(t.Context()))

	for _, attemptID := range []ids.AttemptID{pending, running} {
		after, _, err := live.ceremonies.Attempt(t.Context(), attemptID)
		require.NoError(t, err)
		require.Equal(t, account.AttemptStateNativeStateLost, after.State,
			"a live attempt survived the restart")
		require.True(t, after.StartedAt.Valid, "a lost attempt has no start instant the schema requires")
		require.True(t, after.EndedAt.Valid)
		require.Equal(t, account.AttemptFailureNativeStateLost.String(), after.ErrorCode.Val)
	}

	material, _, err := live.ceremonies.Material(t.Context(), seeded.accountID, 0)
	require.NoError(t, err)
	require.Equal(t, account.MaterialStateQuarantined, material.State,
		"uncertain material survived the restart as PENDING")

	epoch, _, err := live.ceremonies.Epoch(t.Context(), seeded.accountID, 0)
	require.NoError(t, err)
	require.Equal(t, account.EpochStateQuarantined, epoch.State,
		"the epoch of quarantined material was left live")
}

// An attempt that already recorded its outcome is not rewritten by the
// restart: attempts are monotonic-terminal.
func TestReconcileLeavesTerminalAttemptsAlone(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)
	seeded := live.seedAccount(t)

	done := live.seedAttempt(t, seeded, account.AttemptKindDKG, account.AttemptStatePending)
	require.NoError(t, live.ceremonies.Begin(t.Context(), done))
	_, err := live.ceremonies.Succeed(t.Context(), accountservice.Outcome{
		AttemptID: done,
		Response: artifact.Response{
			Canonical: []byte("attestation"), IdentitySignature: []byte("signature"), QuorumSignature: nil,
		},
		Material:   nil,
		EpochState: account.EpochStateAttested,
		AuditEvent: audit.EventTypeKeyAttestationEmitted,
	})
	require.NoError(t, err)

	before, _, err := live.ceremonies.Attempt(t.Context(), done)
	require.NoError(t, err)

	require.NoError(t, live.ceremonies.ReconcileNativeState(t.Context()))

	after, _, err := live.ceremonies.Attempt(t.Context(), done)
	require.NoError(t, err)
	require.Equal(t, account.AttemptStateSucceeded, after.State)
	require.Equal(t, before.ResponseBytes, after.ResponseBytes,
		"a committed attestation was rewritten by the restart repair")
}

// The shutdown step quarantines uncommitted material without touching the
// attempts, which the step before it owns.
func TestQuarantinePendingMaterialLeavesAttemptsAlone(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)
	seeded := live.seedAccount(t)

	running := live.seedAttempt(t, seeded, account.AttemptKindDKG, account.AttemptStateRunning)
	live.seedMaterial(t, seeded)

	require.NoError(t, live.ceremonies.QuarantinePendingMaterial(t.Context()))

	material, _, err := live.ceremonies.Material(t.Context(), seeded.accountID, 0)
	require.NoError(t, err)
	require.Equal(t, account.MaterialStateQuarantined, material.State)

	attempt, _, err := live.ceremonies.Attempt(t.Context(), running)
	require.NoError(t, err)
	require.Equal(t, account.AttemptStateRunning, attempt.State,
		"the material quarantine moved an attempt the abort step owns")
}

// A share committed in ONE transaction with its own SUCCEEDED key attestation
// is committed, not uncertain: a restart between the key generation and the
// certificate must leave it activatable. The alternative bricks
// the account on any ordinary stop and start, permanently.
func TestAnAttestedShareSurvivesARestart(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)
	seeded := live.seedAccount(t)

	id := live.seedAttempt(t, seeded, account.AttemptKindDKG, account.AttemptStateRunning)

	_, err := live.ceremonies.Succeed(t.Context(), accountservice.Outcome{
		AttemptID: id,
		Response: artifact.Response{
			Canonical: []byte("attestation"), IdentitySignature: []byte("signature"), QuorumSignature: nil,
		},
		Material:   live.material(seeded, account.MaterialStatePending),
		EpochState: account.EpochStateAttested,
		AuditEvent: audit.EventTypeKeyAttestationEmitted,
	})
	require.NoError(t, err)

	require.NoError(t, live.ceremonies.ReconcileNativeState(t.Context()))
	require.NoError(t, live.ceremonies.QuarantinePendingMaterial(t.Context()))

	material, _, err := live.ceremonies.Material(t.Context(), seeded.accountID, 0)
	require.NoError(t, err)
	require.Equal(t, account.MaterialStatePending, material.State,
		"a committed post-DKG share was quarantined by an ordinary restart")

	epoch, _, err := live.ceremonies.Epoch(t.Context(), seeded.accountID, 0)
	require.NoError(t, err)
	require.Equal(t, account.EpochStateAttested, epoch.State, "the epoch of a committed share was quarantined")
}

// And a share whose key generation never finished IS uncertain, so it is
// quarantined with its epoch — the case the sweep exists for.
func TestAShareWhoseKeyGenerationNeverFinishedIsQuarantined(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)
	seeded := live.seedAccount(t)

	live.seedAttempt(t, seeded, account.AttemptKindDKG, account.AttemptStateRunning)
	live.seedMaterial(t, seeded)

	require.NoError(t, live.ceremonies.ReconcileNativeState(t.Context()))

	material, _, err := live.ceremonies.Material(t.Context(), seeded.accountID, 0)
	require.NoError(t, err)
	require.Equal(t, account.MaterialStateQuarantined, material.State)

	epoch, _, err := live.ceremonies.Epoch(t.Context(), seeded.accountID, 0)
	require.NoError(t, err)
	require.Equal(t, account.EpochStateQuarantined, epoch.State)
}

// A signing transaction of an account that moved to a later key epoch, whose
// attempt was running when the process stopped, is closed by the restart
// under the code of a key epoch change: the attempt the restart ends can no
// longer sign it, and no other attempt can either.
func TestARestartClosesSigningRowsLeftBehind(t *testing.T) {
	t.Parallel()

	live := newLiveCeremonies(t)
	seeded := live.seedAccount(t)
	left := live.seedSigning(t, seeded)
	live.moveAccount(t, seeded)

	require.NoError(t, live.ceremonies.ReconcileNativeState(t.Context()))

	closed, found, err := postgres.NewTransactionRepo(live.handle).GetByIntentID(t.Context(), left.IntentID)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, transactiondomain.StateFailed, closed.State, "the signing row was left behind")
	require.Equal(t, null.From(transactiondomain.ReasonKeyEpochChanged), closed.FailureCode)
	require.Equal(t, left.SigningAttemptID, closed.SigningAttemptID)

	ended, _, err := live.ceremonies.Attempt(t.Context(), left.SigningAttemptID)
	require.NoError(t, err)
	require.Equal(t, account.AttemptStateNativeStateLost, ended.State)
}

// seedSigning stores, at key epoch 0 of the seeded account, an approved
// transaction and a running signing attempt it signs under, and returns the
// transaction.
func (l *liveCeremonies) seedSigning(t *testing.T, seeded seededAccount) *transactiondomain.Transaction {
	t.Helper()

	now := liveNow()
	request := []byte("the signing request")
	attempt, err := account.NewAttempt(account.AttemptParams{
		AttemptID: ids.AttemptID(uuid.Must(uuid.NewV7())), AccountID: seeded.accountID, KeyEpoch: 0,
		Kind: account.AttemptKindSigning, RequestBytes: request, RequestHash: artifact.Hash(request),
		ExpiresAt: now.Add(time.Hour),
	}, now)
	require.NoError(t, err)

	value := faketransaction.Transaction()
	value.AccountID, value.KeyEpoch = seeded.accountID, 0
	approval := []byte("the manager's approval")

	attempts := postgres.NewCeremonyAttemptRepo(l.handle)
	transactions := postgres.NewTransactionRepo(l.handle)

	require.NoError(t, l.manager.Do(t.Context(), func(ctx context.Context) error {
		inserted, insertErr := attempts.Insert(ctx, attempt)
		require.NoError(t, insertErr)
		require.True(t, inserted)
		require.NoError(t, attempt.Run(now))

		affected, updateErr := attempts.UpdateOutcome(ctx, attempt)
		require.NoError(t, updateErr)
		require.Equal(t, int64(1), affected)

		inserted, insertErr = transactions.Insert(ctx, value)
		require.NoError(t, insertErr)
		require.True(t, inserted)

		value.State = transactiondomain.StateApproved
		value.Decision = &transactiondomain.StoredDecision{
			Decision: transactiondomain.DecisionApproved, Source: transactiondomain.DecisionSourceManager,
			ArtifactBytes: approval, ArtifactHash: artifact.Hash(approval), DecidedAt: now,
		}
		affected, updateErr = transactions.UpdateDecision(ctx, value)
		require.NoError(t, updateErr)
		require.Equal(t, int64(1), affected)

		value.State, value.SigningAttemptID = transactiondomain.StateSigning, attempt.AttemptID
		affected, updateErr = transactions.UpdateSigningAttempt(ctx, value, ids.AttemptID{})
		require.NoError(t, updateErr)
		require.Equal(t, int64(1), affected)

		return nil
	}))

	return value
}

// moveAccount puts the seeded account on key epoch 1, as its owner: the
// epoch row of key epoch 1 and the account row's key epoch, which is what a
// switch of the account leaves for the transactions bound to key epoch 0.
func (l *liveCeremonies) moveAccount(t *testing.T, seeded seededAccount) {
	t.Helper()

	for _, statement := range []string{
		`INSERT INTO account_epochs (account_id, key_epoch, state, created_at, updated_at)
			VALUES ($1, 1, 'preparing', $2, $2)`,
		"UPDATE accounts SET key_epoch = 1, updated_at = $2 WHERE account_id = $1",
	} {
		_, err := l.database.Owner.Exec(t.Context(), statement, seeded.accountID.UUID(), liveNow())
		require.NoError(t, err, "%s", statement)
	}
}
