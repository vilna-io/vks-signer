package fake_transaction_test

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain/evm"

	"github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/testutil/factories/fake_transaction"
)

func TestTransaction(t *testing.T) {
	t.Parallel()

	t.Run("produces a pending row whose projections come from its own intent", func(t *testing.T) {
		t.Parallel()

		row := fake_transaction.Transaction()

		intent, err := artifacts.DecodeTransactionIntent(row.IntentBytes)
		require.NoError(t, err, "the stored bytes are not an intent the artifact can read back")

		require.NoError(t, intent.Validate())
		require.Equal(t, transaction.StatePendingDecision, row.State)
		require.Equal(t, intent.Hash(), row.IntentHash,
			"the row's hash is the intent's own identity, not a second opinion")
		require.Equal(t, intent.IntentID, row.IntentID.UUID())
		require.Equal(t, intent.ChainGID, row.ChainGID)

		// The family-encoded payload and displayed network label must agree.
		decoded, err := evm.DecodeIntent(intent.Payload)
		require.NoError(t, err)
		require.Equal(t, evm.ActionTransfer, decoded.Action)
	})

	t.Run("produces unique transactions", func(t *testing.T) {
		t.Parallel()

		first, second := fake_transaction.Transaction(), fake_transaction.Transaction()

		require.NotEqual(t, first.IntentID, second.IntentID)
		require.NotEqual(t, first.IntentHash, second.IntentHash,
			"two intents with different content hashed alike")
	})
}

func TestIntent(t *testing.T) {
	t.Parallel()

	t.Run("is born inside its own window", func(t *testing.T) {
		t.Parallel()

		intent := fake_transaction.Intent()

		require.NoError(t, intent.Validate())
		require.Greater(t, intent.ExpiresAtUnixMs, intent.CreatedAtUnixMs)
	})
}
