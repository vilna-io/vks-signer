package transactionservice_test

import (
	"context"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"

	"github.com/vilna-io/vks-signer/internal/app/transactionservice"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
)

// The node's own transactions once their account moved to a later key
// epoch. The switch itself is not run here: what this package reads of it is
// the key epoch of the account row, which moveAccount rewrites as the switch
// leaves it.

// signing stores an approved transaction and a running signing attempt over
// it, and returns the transaction as the adoption left it.
func (l *liveTransactions) signing(
	t *testing.T, announcements *transactionservice.Announcements,
) *transactiondomain.Transaction {
	t.Helper()

	approved := l.seedApproved(t, announcements)
	attemptID := ids.AttemptID(uuid.Must(uuid.NewV7()))

	_, err := announcements.AdoptSigning(t.Context(), transactionservice.AdoptionDTO{
		IntentID: approved.IntentID, AttemptID: attemptID,
		RequestBytes: approved.IntentBytes, RequestHash: approved.IntentHash,
		ExpiresAt: testNow().Add(time.Hour),
	})
	require.NoError(t, err)
	require.NoError(t, announcements.BeginSigning(t.Context(), attemptID))

	stored := l.read(t, approved.IntentID)
	require.Equal(t, transactiondomain.StateSigning, stored.State)

	return stored
}

// attempt reads the signing attempt's row.
func (l *liveTransactions) attempt(t *testing.T, attemptID ids.AttemptID) *account.Attempt {
	t.Helper()

	stored, found, err := postgres.NewCeremonyAttemptRepo(l.handle).GetByAttemptID(t.Context(), attemptID)
	require.NoError(t, err)
	require.True(t, found)

	return stored
}

// moveAccount puts the fixture's account on the next key epoch, as its
// owner: the epoch row of that key epoch and the account row's key epoch,
// which is what a switch of the account leaves for the transactions bound to
// the key epoch before it.
func (l *liveTransactions) moveAccount(t *testing.T) {
	t.Helper()

	accountID := testAccountID().UUID()
	next := pendingTransaction(t).KeyEpoch + 1

	_, err := l.pool.Exec(t.Context(),
		`INSERT INTO account_epochs (account_id, key_epoch, state, created_at, updated_at)
		VALUES ($1, $2, 'preparing', $3, $3)`, accountID, next, testNow())
	require.NoError(t, err)

	_, err = l.pool.Exec(t.Context(), "UPDATE accounts SET key_epoch = $2 WHERE account_id = $1", accountID, next)
	require.NoError(t, err)
}

// A signing attempt still live when its account moved may end later without
// success; the unit that ends it then closes its transaction, which no
// attempt can sign any more, under the code of a key epoch change, keeping
// its decision and its attempt. The same attempt ending before any switch
// leaves the transaction signing, for the hub to sign it again.
func TestASigningAttemptEndingAfterTheSwitchClosesItsTransaction(t *testing.T) {
	t.Parallel()

	t.Run("after the switch", func(t *testing.T) {
		t.Parallel()

		live := newLiveTransactions(t, nil, testNow)
		announcements := live.announcements(t)
		signing := live.signing(t, announcements)
		live.moveAccount(t)

		recorded, err := announcements.FailSigning(
			t.Context(), signing.SigningAttemptID, account.AttemptStateFailed, account.AttemptFailureLibraryFailed)
		require.NoError(t, err)
		require.True(t, recorded)

		closed := live.read(t, signing.IntentID)
		require.Equal(t, transactiondomain.StateFailed, closed.State, "the transaction stayed signing")
		require.Equal(t, null.From(transactiondomain.ReasonKeyEpochChanged), closed.FailureCode)
		require.Equal(t, signing.Decision, closed.Decision, "the closure changed the decision")
		require.Equal(t, signing.SigningAttemptID, closed.SigningAttemptID, "the closure changed the attempt")

		ended := live.attempt(t, signing.SigningAttemptID)
		require.Equal(t, account.AttemptStateFailed, ended.State)
		require.Equal(
			t,
			null.From(account.AttemptFailureLibraryFailed.String()),
			ended.ErrorCode,
			"the attempt lost its own reason",
		)
	})

	t.Run("before any switch", func(t *testing.T) {
		t.Parallel()

		live := newLiveTransactions(t, nil, testNow)
		announcements := live.announcements(t)
		signing := live.signing(t, announcements)

		recorded, err := announcements.FailSigning(
			t.Context(), signing.SigningAttemptID, account.AttemptStateFailed, account.AttemptFailureLibraryFailed)
		require.NoError(t, err)
		require.True(t, recorded)

		kept := live.read(t, signing.IntentID)
		require.Equal(t, transactiondomain.StateSigning, kept.State,
			"a transaction of the account's own key epoch was closed with its attempt")
		require.False(t, kept.FailureCode.Valid)
	})
}

// The unit that ends a signing attempt takes the account row before the
// transaction row, in a mode that waits for the switch: while another
// transaction holds the account row FOR NO KEY UPDATE, the switch's own
// mode, FailSigning waits without the transaction or the attempt row, and it
// finishes once the account row is free.
func TestFailSigningTakesTheAccountBeforeTheTransaction(t *testing.T) {
	t.Parallel()

	live := newLiveTransactions(t, nil, testNow)
	announcements := live.announcements(t)
	signing := live.signing(t, announcements)

	holder, err := live.pool.Begin(t.Context())
	require.NoError(t, err)

	defer func() { _ = holder.Rollback(context.WithoutCancel(t.Context())) }()

	_, err = holder.Exec(t.Context(), "SELECT 1 FROM accounts WHERE account_id = $1 FOR NO KEY UPDATE",
		testAccountID().UUID())
	require.NoError(t, err)

	failing := make(chan error, 1)

	go func() {
		_, failErr := announcements.FailSigning(
			context.WithoutCancel(
				t.Context(),
			),
			signing.SigningAttemptID,
			account.AttemptStateFailed,
			account.AttemptFailureLibraryFailed,
		)
		failing <- failErr
	}()

	pgtest.AwaitRowLockWaiters(t, live.database, 1, 10*time.Second, "FailSigning never waited on the account row")

	for _, row := range []struct{ name, sql string }{
		{"transaction", "SELECT 1 FROM transactions WHERE intent_id = $1 FOR UPDATE NOWAIT"},
		{"attempt", "SELECT 1 FROM ceremony_attempts WHERE attempt_id = $1 FOR UPDATE NOWAIT"},
	} {
		key := signing.IntentID.UUID()
		if row.name == "attempt" {
			key = signing.SigningAttemptID.UUID()
		}

		probe, beginErr := live.pool.Begin(t.Context())
		require.NoError(t, beginErr)

		// Rolled back before the assertion, so that a failing probe returns
		// its connection to the pool the cleanup closes.
		_, probeErr := probe.Exec(t.Context(), row.sql, key)
		require.NoError(t, probe.Rollback(t.Context()))
		require.NoError(t, probeErr, "FailSigning held the %s row while it waited on the account row", row.name)
	}

	require.NoError(t, holder.Rollback(t.Context()))
	require.NoError(t, <-failing)
	require.Equal(t, account.AttemptStateFailed, live.attempt(t, signing.SigningAttemptID).State)
}

// The unit that ends a signing attempt takes the account row in a mode that
// leaves free the key share a row referencing the account takes through its
// foreign key, an audit event's among them: while another transaction holds
// the account row FOR KEY SHARE, FailSigning does not wait and ends the
// attempt.
func TestFailSigningDoesNotWaitForAKeyShareOfTheAccount(t *testing.T) {
	t.Parallel()

	requireFailSigningDoesNotWaitFor(t, "FOR KEY SHARE")
}

// Two units that end signing attempts of one account do not wait for each
// other: while another transaction holds the account row FOR SHARE, the
// lock such a unit takes, FailSigning does not wait and ends the attempt.
func TestFailSigningDoesNotWaitForAnotherEndOfAnAttemptOfTheAccount(t *testing.T) {
	t.Parallel()

	requireFailSigningDoesNotWaitFor(t, "FOR SHARE")
}

// requireFailSigningDoesNotWaitFor checks that FailSigning ends a signing
// attempt without waiting while another transaction holds the attempt's
// account row in mode.
func requireFailSigningDoesNotWaitFor(t *testing.T, mode string) {
	t.Helper()

	live := newLiveTransactions(t, nil, testNow)
	announcements := live.announcements(t)
	signing := live.signing(t, announcements)

	holder, err := live.pool.Begin(t.Context())
	require.NoError(t, err)

	defer func() { _ = holder.Rollback(context.WithoutCancel(t.Context())) }()

	_, err = holder.Exec(t.Context(), "SELECT 1 FROM accounts WHERE account_id = $1 "+mode,
		testAccountID().UUID())
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	recorded, err := announcements.FailSigning(ctx, signing.SigningAttemptID, account.AttemptStateFailed,
		account.AttemptFailureLibraryFailed)
	require.NoError(t, err, "FailSigning waited while the account row was held %s", mode)
	require.True(t, recorded)
	require.Equal(t, account.AttemptStateFailed, live.attempt(t, signing.SigningAttemptID).State)
}

// A signing attempt still live when its account moved keeps its binding and
// may finish: the result it hands in is stored, and the transaction is
// signed.
func TestAResultOfTheSigningRowLeftOpenIsStored(t *testing.T) {
	t.Parallel()

	live := newLiveTransactions(t, nil, testNow)
	announcements := live.announcements(t)
	signing := live.signing(t, announcements)
	live.moveAccount(t)

	require.NoError(t, announcements.CompleteSigning(t.Context(), transactionservice.ResultDTO{
		IntentID: signing.IntentID, AttemptID: signing.SigningAttemptID,
		Result:         []byte("the result of the attempt left open"),
		RawTransaction: []byte{0x02, 0xf8}, TransactionHash: "0xabc", Form: chain.FormTransaction,
	}))

	stored := live.read(t, signing.IntentID)
	require.Equal(t, transactiondomain.StateSigned, stored.State, "the result of the attempt left open was not stored")
	require.Equal(t, []byte("the result of the attempt left open"), stored.Result.PayloadBytes)
	require.Equal(t, account.AttemptStateSucceeded, live.attempt(t, signing.SigningAttemptID).State)
}
