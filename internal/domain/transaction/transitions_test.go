package transaction_test

import (
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/gokern/transition"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/transaction"
)

// The manager decides a transaction, an adopted attempt starts signing, and a
// result completes it. Exercise every state/command pair.

func signingInstant() time.Time {
	return time.Date(2026, time.September, 10, 9, 0, 0, 0, time.UTC)
}

func transactionIn(state transaction.State) *transaction.Transaction {
	return &transaction.Transaction{State: state}
}

func TestTransactionCommandsWalkTheWholeTable(t *testing.T) {
	t.Parallel()

	attempt := ids.AttemptID(uuid.Must(uuid.NewV7()))

	moves := []struct {
		name   string
		target transaction.State
		apply  func(*transaction.Transaction) error
	}{
		{"Approve", transaction.StateApproved, func(tx *transaction.Transaction) error {
			return tx.Approve(&transaction.StoredDecision{ArtifactHash: "hash"}, signingInstant())
		}},
		{"Reject", transaction.StateRejected, func(tx *transaction.Transaction) error {
			return tx.Reject(&transaction.StoredDecision{ArtifactHash: "hash"}, signingInstant())
		}},
		{"StartSigning", transaction.StateSigning, func(tx *transaction.Transaction) error {
			return tx.StartSigning(attempt, signingInstant())
		}},
		{
			"MarkParticipationCompleted",
			transaction.StateParticipationCompleted,
			func(tx *transaction.Transaction) error {
				return tx.MarkParticipationCompleted(signingInstant())
			},
		},
		{"MarkSigned", transaction.StateSigned, func(tx *transaction.Transaction) error {
			return tx.MarkSigned(&transaction.StoredResult{TransactionHash: "0xhash"}, signingInstant())
		}},
		{"Fail", transaction.StateFailed, func(tx *transaction.Transaction) error {
			return tx.Fail(transaction.ReasonIntentInvalid, signingInstant())
		}},
		{"CloseForKeyEpoch", transaction.StateFailed, func(tx *transaction.Transaction) error {
			return tx.CloseForKeyEpoch(signingInstant())
		}},
	}

	allowedFrom := map[string][]transaction.State{
		"Approve": {transaction.StatePendingDecision},
		"Reject":  {transaction.StatePendingDecision},
		"StartSigning": {
			transaction.StateApproved,
			transaction.StateSigning,
			transaction.StateParticipationCompleted,
		},
		"MarkParticipationCompleted": {transaction.StateSigning},
		"MarkSigned":                 {transaction.StateSigning},
		"Fail":                       {transaction.StatePendingDecision},
		"CloseForKeyEpoch": {
			transaction.StatePendingDecision,
			transaction.StateApproved,
			transaction.StateSigning,
		},
	}

	for _, from := range transaction.StateValues() {
		for _, move := range moves {
			t.Run(string(from)+"->"+move.name, func(t *testing.T) {
				t.Parallel()

				live := false
				for _, state := range allowedFrom[move.name] {
					live = live || state == from
				}

				value := transactionIn(from)

				err := move.apply(value)

				if live {
					require.NoError(t, err)
					require.Equal(t, move.target, value.State)
				} else {
					require.ErrorIs(t, err, transition.ErrForbidden)
					require.Equal(t, from, value.State, "a refused move left the row as it was")
				}
			})
		}
	}
}

func TestStartSigningFromSigningIsTheRemintRepoint(t *testing.T) {
	t.Parallel()

	// The one self-edge in the table: a transaction already signing under a
	// terminal attempt is repointed at the Hub's replacement. Refusing here
	// would strand every restarted signature until the intent expired.
	first := ids.AttemptID(uuid.Must(uuid.NewV7()))
	second := ids.AttemptID(uuid.Must(uuid.NewV7()))

	value := transactionIn(transaction.StateSigning)
	value.SigningAttemptID = first

	require.NoError(t, value.StartSigning(second, signingInstant()))
	require.Equal(t, transaction.StateSigning, value.State)
	require.Equal(t, second, value.SigningAttemptID)
	require.Equal(t, signingInstant(), value.UpdatedAt)
}

func TestApproveCarriesTheStoredDecision(t *testing.T) {
	t.Parallel()

	value := transactionIn(transaction.StatePendingDecision)
	decision := &transaction.StoredDecision{ArtifactHash: "the-hash", DecidedAt: signingInstant()}

	require.NoError(t, value.Approve(decision, signingInstant()))

	require.Equal(t, transaction.StateApproved, value.State)
	require.Equal(t, decision, value.Decision)
	require.Equal(t, signingInstant(), value.UpdatedAt)
}

func TestMarkSignedCarriesTheStoredResult(t *testing.T) {
	t.Parallel()

	value := transactionIn(transaction.StateSigning)
	result := &transaction.StoredResult{
		RawTransaction:  []byte("raw"),
		TransactionHash: "0xhash",
		PayloadBytes:    []byte("payload"),
		PayloadHash:     "hash",
	}

	require.NoError(t, value.MarkSigned(result, signingInstant()))

	require.Equal(t, transaction.StateSigned, value.State)
	require.Equal(t, result, value.Result)
	require.Equal(t, signingInstant(), value.UpdatedAt)
}

func TestStatePredicates(t *testing.T) {
	t.Parallel()

	for _, state := range transaction.StateValues() {
		require.Equal(t, state == transaction.StatePendingDecision, state.AwaitingDecision())
		require.Equal(t, state == transaction.StateExpired, state.Expired())
		require.Equal(t, state == transaction.StateSigned, state.Signed())
		require.Equal(t,
			state == transaction.StateApproved || state == transaction.StateSigning ||
				state == transaction.StateSigned || state == transaction.StateParticipationCompleted,
			state.Adoptable())
	}
}

// Both ends are terminal: nothing writes over a row that already reached
// them. failed has two writers INTO it -- the ingress refusal, from
// pending_decision, and the closure of a transaction of a key epoch the
// account left -- and expired has none at all: an attempt failing or lapsing
// leaves the transaction in signing on purpose (the Hub owns the remint
// rules), and a window that closes is refused at the decide and adopt doors
// rather than written over the row.
func TestTheTwoRefusalStatesHaveNoWriter(t *testing.T) {
	t.Parallel()

	for _, state := range []transaction.State{transaction.StateFailed, transaction.StateExpired} {
		value := transactionIn(state)

		require.ErrorIs(t, value.Approve(&transaction.StoredDecision{}, signingInstant()),
			transition.ErrForbidden)
		require.ErrorIs(t, value.Reject(&transaction.StoredDecision{}, signingInstant()),
			transition.ErrForbidden)
		require.ErrorIs(t, value.StartSigning(ids.AttemptID(uuid.Must(uuid.NewV7())), signingInstant()),
			transition.ErrForbidden)
		require.ErrorIs(t, value.MarkSigned(&transaction.StoredResult{}, signingInstant()),
			transition.ErrForbidden)
		require.ErrorIs(t, value.Fail(transaction.ReasonIntentInvalid, signingInstant()),
			transition.ErrForbidden)
		require.ErrorIs(t, value.CloseForKeyEpoch(signingInstant()), transition.ErrForbidden)
		require.Equal(t, state, value.State)
	}
}

// Fail records the reason the row is read as, and refuses to record none: the
// storage CHECK requires one for every terminal shape, and a caller that
// passed the empty string is asking for a row the schema will not take.
func TestFailRecordsItsReasonAndRefusesNone(t *testing.T) {
	t.Parallel()

	value := transactionIn(transaction.StatePendingDecision)

	require.ErrorIs(t, value.Fail("", signingInstant()), transaction.ErrReasonMissing)
	require.Equal(t, transaction.StatePendingDecision, value.State,
		"a refusal with no reason moved the row anyway")

	require.NoError(t, value.Fail(transaction.ReasonIntentInvalid, signingInstant()))
	require.Equal(t, transaction.StateFailed, value.State)
	require.Equal(t, transaction.ReasonIntentInvalid, value.FailureCode.Val)
	require.Equal(t, signingInstant(), value.UpdatedAt)
	require.Nil(t, value.Decision, "a refusal invented a manager decision")
}

// RefusedAtIngress is what the announce path answers a redelivery FROM, and
// its answer is the recorded reason -- so a row carrying none is not a
// refusal it can answer from. Naming the code in the predicate rather than
// assuming it is what keeps the Hub-facing ingress from dereferencing nil.
func TestRefusedAtIngressRequiresTheRecordedReason(t *testing.T) {
	t.Parallel()

	require.False(t, (*transaction.Transaction)(nil).RefusedAtIngress())

	refused := transactionIn(transaction.StatePendingDecision)
	require.NoError(t, refused.Fail(transaction.ReasonIntentInvalid, signingInstant()))
	require.True(t, refused.RefusedAtIngress())

	codeless := transactionIn(transaction.StateFailed)
	require.False(t, codeless.RefusedAtIngress(),
		"a failed row with no recorded reason was answered as a refusal")

	// The other shape of failed: a signing attempt's failure, which carries
	// the manager's approval. It is terminal too, and it is not this.
	code := transaction.ReasonIntentInvalid
	decided := transactionIn(transaction.StateFailed)
	decided.FailureCode = null.From(code)
	decided.Decision = &transaction.StoredDecision{Decision: transaction.DecisionApproved}
	require.False(t, decided.RefusedAtIngress())
}

func TestParticipationCompletesOnlyTheLocalWork(t *testing.T) {
	t.Parallel()
	value := transactionIn(transaction.StateSigning)
	value.Decision = &transaction.StoredDecision{ArtifactHash: "approval"}
	attempt := ids.AttemptID(uuid.Must(uuid.NewV7()))
	value.SigningAttemptID = attempt
	require.NoError(t, value.MarkParticipationCompleted(signingInstant()))
	require.Equal(t, transaction.StateParticipationCompleted, value.State)
	require.False(t, value.State.Signed())
	require.True(t, value.State.Adoptable())
	require.Nil(t, value.Result)
	require.Equal(t, "approval", value.Decision.ArtifactHash)
	require.Equal(t, attempt, value.SigningAttemptID)
	require.Equal(t, signingInstant(), value.UpdatedAt)
	require.NoError(t, value.StartSigning(ids.AttemptID(uuid.Must(uuid.NewV7())), signingInstant()))
}

// A state no table declares allows nothing, so a row holding a value the code
// does not know fails closed instead of walking out of it.
func TestAnUndeclaredStateAllowsNoCommand(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, time.September, 10, 9, 0, 0, 0, time.UTC)

	require.ErrorIs(t, transactionIn("bogus").Approve(&transaction.StoredDecision{}, now), transition.ErrForbidden)
	require.ErrorIs(t, transactionIn("bogus").StartSigning(ids.AttemptID{}, now), transition.ErrForbidden)
	require.ErrorIs(t, transactionIn("bogus").Fail("code", now), transition.ErrForbidden)
}

// approvedTransaction is a transaction the manager approved, signing under
// the attempt when one is given.
func approvedTransaction(state transaction.State, attemptID ids.AttemptID) *transaction.Transaction {
	value := transactionIn(state)
	value.Decision = &transaction.StoredDecision{
		Decision: transaction.DecisionApproved, Source: transaction.DecisionSourceManager, ArtifactHash: "approval",
	}
	value.SigningAttemptID = attemptID

	return value
}

// An approved transaction of a key epoch the account left fails under the
// closure's reason and keeps the manager's approval; no attempt is invented.
// The ingress refusal stays the command of an undecided row alone.
func TestAnApprovedTransactionMayFail(t *testing.T) {
	t.Parallel()

	value := approvedTransaction(transaction.StateApproved, ids.AttemptID{})

	require.NoError(t, value.CloseForKeyEpoch(signingInstant()))
	require.Equal(t, transaction.StateFailed, value.State)
	require.Equal(t, null.From(transaction.ReasonKeyEpochChanged), value.FailureCode)
	require.Equal(t, "approval", value.Decision.ArtifactHash, "the closure dropped the approval")
	require.Equal(t, ids.AttemptID{}, value.SigningAttemptID)
	require.Equal(t, signingInstant(), value.UpdatedAt)

	refused := approvedTransaction(transaction.StateApproved, ids.AttemptID{})
	require.ErrorIs(t, refused.Fail(transaction.ReasonIntentInvalid, signingInstant()), transition.ErrForbidden,
		"an ingress refusal was written over a manager's approval")
	require.Equal(t, transaction.StateApproved, refused.State)
}

// A signing transaction whose attempt ended without success fails under the
// closure's reason and keeps the attempt it was signing under.
func TestASigningTransactionMayFail(t *testing.T) {
	t.Parallel()

	attempt := ids.AttemptID(uuid.Must(uuid.NewV7()))
	value := approvedTransaction(transaction.StateSigning, attempt)

	require.NoError(t, value.CloseForKeyEpoch(signingInstant()))
	require.Equal(t, transaction.StateFailed, value.State)
	require.Equal(t, null.From(transaction.ReasonKeyEpochChanged), value.FailureCode)
	require.Equal(t, attempt, value.SigningAttemptID, "the closure dropped the attempt")
	require.NotNil(t, value.Decision)
	require.False(t, value.RefusedAtIngress())

	refused := approvedTransaction(transaction.StateSigning, attempt)
	require.ErrorIs(t, refused.Fail(transaction.ReasonIntentInvalid, signingInstant()), transition.ErrForbidden)
	require.Equal(t, transaction.StateSigning, refused.State)
}

// An undecided row closed for a key epoch change carries no decision, as an
// ingress refusal does, and is still not one: its code is the closure's.
func TestAnUndecidedRowClosedForAKeyEpochIsNotAnIngressRefusal(t *testing.T) {
	t.Parallel()

	value := transactionIn(transaction.StatePendingDecision)

	require.NoError(t, value.CloseForKeyEpoch(signingInstant()))
	require.Equal(t, transaction.StateFailed, value.State)
	require.Nil(t, value.Decision)
	require.False(t, value.RefusedAtIngress(), "a closure for a key epoch change was read as an ingress refusal")
}
