package transaction_test

import (
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/chain/evm"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/transaction"
)

func baseTransaction() *transaction.Transaction {
	return &transaction.Transaction{
		IntentID:    ids.IntentID(uuid.Must(uuid.NewV7())),
		AccountID:   ids.AccountID(uuid.Must(uuid.NewV7())),
		KeyEpoch:    0,
		Kind:        evm.ActionTransfer.Kind(),
		ChainGID:    "eip155:11155111",
		State:       transaction.StatePendingDecision,
		IntentBytes: []byte{0x01, 0x02},
		IntentHash:  "sha256:aa",
		View: transaction.StoredView{
			Kind:    evm.ActionTransfer.Kind(),
			Form:    chain.FormTransaction,
			Digests: [][]byte{{0x0a}, {0x0b}},
			Body:    []byte(`{"family":"evm"}`),
		},
		ReceivedAt: time.UnixMilli(1).UTC(),
		ExpiresAt:  time.UnixMilli(2).UTC(),
		CreatedAt:  time.UnixMilli(1).UTC(),
		UpdatedAt:  time.UnixMilli(1).UTC(),
	}
}

func TestCloneIsolatesEveryMutableField(t *testing.T) {
	t.Parallel()

	base := baseTransaction()
	decidedAt := time.UnixMilli(3).UTC()
	base.State = transaction.StateApproved
	base.Decision = &transaction.StoredDecision{
		Decision:      transaction.DecisionApproved,
		Source:        transaction.DecisionSourceManager,
		ArtifactBytes: []byte{0x03},
		ArtifactHash:  "sha256:bb",
		DecidedAt:     decidedAt,
	}
	base.SigningAttemptID = ids.AttemptID(uuid.Must(uuid.NewV7()))
	base.State = transaction.StateSigned
	base.Result = &transaction.StoredResult{
		RawTransaction:  []byte{0x04},
		TransactionHash: "0xhash",
		PayloadBytes:    []byte{0x05},
		PayloadHash:     "sha256:cc",
	}
	failure := "signing_failed"
	base.FailureCode = null.From(failure)

	clone := base.Clone()
	clone.View.Body[0] = 'X'
	clone.View.Digests[0][0] = 0xff
	clone.IntentBytes[0] = 0xff
	clone.FailureCode.Val = "other"
	clone.Decision.ArtifactBytes[0] = 0xff
	clone.Result.RawTransaction[0] = 0xff

	require.JSONEq(t, `{"family":"evm"}`, string(base.View.Body))
	require.Equal(t, [][]byte{{0x0a}, {0x0b}}, base.View.Digests)
	require.Equal(t, []byte{0x01, 0x02}, base.IntentBytes)
	require.Equal(t, "signing_failed", base.FailureCode.Val)
	require.Equal(t, []byte{0x03}, base.Decision.ArtifactBytes)
	require.Equal(t, []byte{0x04}, base.Result.RawTransaction)

	require.Nil(t, (*transaction.Transaction)(nil).Clone())
}

func TestSameImmutableInput(t *testing.T) {
	t.Parallel()

	base := baseTransaction()

	same := base.Clone()
	same.State = transaction.StateSigned
	require.True(t, base.SameImmutableInput(same),
		"a different state is a different reading, not a different intent")

	cases := map[string]func(*transaction.Transaction){
		"different intent id": func(tx *transaction.Transaction) {
			tx.IntentID = ids.IntentID(uuid.Must(uuid.NewV7()))
		},
		"different account": func(tx *transaction.Transaction) {
			tx.AccountID = ids.AccountID(uuid.Must(uuid.NewV7()))
		},
		"different key epoch": func(tx *transaction.Transaction) { tx.KeyEpoch = 2 },
		"different intent hash": func(tx *transaction.Transaction) {
			tx.IntentHash = "sha256:zz"
		},
		"different intent bytes": func(tx *transaction.Transaction) {
			tx.IntentBytes = []byte{0x01, 0x09}
		},
	}

	for name, drift := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			other := base.Clone()
			drift(other)
			require.False(t, base.SameImmutableInput(other), name)
		})
	}

	require.False(t, base.SameImmutableInput(nil))
	require.False(t, (*transaction.Transaction)(nil).SameImmutableInput(base))
}

func TestEnumVocabulariesAreComplete(t *testing.T) {
	t.Parallel()

	require.Equal(t, []transaction.State{
		transaction.StatePendingDecision,
		transaction.StateApproved,
		transaction.StateRejected,
		transaction.StateSigning,
		transaction.StateParticipationCompleted,
		transaction.StateSigned,
		transaction.StateFailed,
		transaction.StateExpired,
	}, transaction.StateValues())
	require.Equal(t, []transaction.Decision{
		transaction.DecisionApproved, transaction.DecisionRejected,
	}, transaction.DecisionValues())
	require.Equal(t, []transaction.DecisionSource{
		transaction.DecisionSourceManager,
	}, transaction.DecisionSources())

	// Every vocabulary is duplicate-free: a repeated word would shadow the
	// first constant and silently widen what a CHECK constraint admits.
	for _, list := range [][]string{
		statesAsStrings(), decisionsAsStrings(), sourcesAsStrings(),
	} {
		seen := make(map[string]struct{}, len(list))
		for _, value := range list {
			_, duplicate := seen[value]
			require.False(t, duplicate, "duplicate enum value %q", value)
			seen[value] = struct{}{}
		}
	}
}

func statesAsStrings() []string {
	states := transaction.StateValues()
	values := make([]string, 0, len(states))
	for _, state := range states {
		values = append(values, string(state))
	}

	return values
}

func decisionsAsStrings() []string {
	decisions := transaction.DecisionValues()
	values := make([]string, 0, len(decisions))
	for _, decision := range decisions {
		values = append(values, string(decision))
	}

	return values
}

func sourcesAsStrings() []string {
	sources := transaction.DecisionSources()
	values := make([]string, 0, len(sources))
	for _, source := range sources {
		values = append(values, string(source))
	}

	return values
}
