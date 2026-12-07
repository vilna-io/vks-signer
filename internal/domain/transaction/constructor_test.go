package transaction_test

import (
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/transaction"
)

func receivedParams(now time.Time) transaction.Params {
	return transaction.Params{
		IntentID:    ids.IntentID(uuid.Must(uuid.NewV7())),
		AccountID:   ids.AccountID(uuid.Must(uuid.NewV7())),
		KeyEpoch:    4,
		Kind:        "transfer",
		ChainGID:    "eip155:1",
		IntentBytes: []byte("intent"),
		IntentHash:  "sha256:" + strings.Repeat("cd", 32),
		ExpiresAt:   now.Add(time.Hour),
	}
}

// A received intent waits for a decision and carries nothing a later command
// writes: no view, decision, signing attempt, result or failure.
func TestNewTransactionWaitsForADecision(t *testing.T) {
	t.Parallel()

	now := time.UnixMilli(5_000).UTC()
	params := receivedParams(now)

	got, err := transaction.NewTransaction(params, now)
	require.NoError(t, err)

	require.Equal(t, transaction.StatePendingDecision, got.State)
	require.Equal(t, params.IntentID, got.IntentID)
	require.Equal(t, params.AccountID, got.AccountID)
	require.Equal(t, int64(4), got.KeyEpoch)
	require.Equal(t, params.Kind, got.Kind)
	require.Equal(t, params.ChainGID, got.ChainGID)
	require.Equal(t, params.IntentBytes, got.IntentBytes)
	require.Equal(t, params.IntentHash, got.IntentHash)
	require.Equal(t, now, got.ReceivedAt)
	require.Equal(t, now, got.CreatedAt)
	require.Equal(t, now, got.UpdatedAt)
	require.Equal(t, params.ExpiresAt, got.ExpiresAt)
	require.Nil(t, got.Decision)
	require.Nil(t, got.Result)
	require.True(t, got.SigningAttemptID.IsZero())
	require.False(t, got.FailureCode.Valid)
	require.False(t, got.FailureDetail.Valid)
	require.Empty(t, got.View.Body)
}

func TestNewTransactionRefusesWhatTheTableRefuses(t *testing.T) {
	t.Parallel()

	now := time.UnixMilli(5_000).UTC()

	for name, change := range map[string]func(*transaction.Params){
		"a window closed before receipt": func(p *transaction.Params) { p.ExpiresAt = now.Add(-time.Second) },
		"a window closing at receipt":    func(p *transaction.Params) { p.ExpiresAt = now },
		"a negative key epoch":           func(p *transaction.Params) { p.KeyEpoch = -1 },
		"no intent bytes":                func(p *transaction.Params) { p.IntentBytes = nil },
		"a malformed digest":             func(p *transaction.Params) { p.IntentHash = "sha256:cd" },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			params := receivedParams(now)
			change(&params)

			got, err := transaction.NewTransaction(params, now)

			require.ErrorIs(t, err, transaction.ErrInvalidTransaction)
			require.Nil(t, got)
		})
	}
}
