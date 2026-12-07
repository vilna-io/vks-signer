package transactionservice_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/app/transactionservice"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

// The refusals below are made after an insert matched nothing: another
// announcement stored the row between the read that found none and the insert.
// The stale read is staged by hiding the stored row from the first lookup, so
// the announcement walks the path a lost race walks, against a real database.

// blindToTheIntentOnce hides the stored intent from the first lookup by id.
type blindToTheIntentOnce struct {
	*postgres.TransactionRepo

	served bool
}

func (r *blindToTheIntentOnce) GetByIntentID(
	ctx context.Context, intentID ids.IntentID,
) (*transactiondomain.Transaction, bool, error) {
	if !r.served {
		r.served = true

		return nil, false, nil
	}

	return r.TransactionRepo.GetByIntentID(ctx, intentID)
}

// blindToTheAttemptOnce hides the stored attempt from the first lookup by id.
type blindToTheAttemptOnce struct {
	*postgres.CeremonyAttemptRepo

	served bool
}

func (r *blindToTheAttemptOnce) GetByAttemptID(
	ctx context.Context, attemptID ids.AttemptID,
) (*account.Attempt, bool, error) {
	if !r.served {
		r.served = true

		return nil, false, nil
	}

	return r.CeremonyAttemptRepo.GetByAttemptID(ctx, attemptID)
}

func (l *liveTransactions) announcementsBlindToTheIntent(
	t *testing.T, views chain.Set,
) *transactionservice.Announcements {
	t.Helper()

	return transactionservice.NewAnnouncements(transactionservice.AnnouncementsParams{
		Manager:  l.manager,
		Repo:     &blindToTheIntentOnce{TransactionRepo: l.repo},
		Attempts: postgres.NewCeremonyAttemptRepo(l.handle),
		Accounts: postgres.NewAccountRepo(l.handle),
		Chains:   views,
		Identity: l.identity,
		Auditor:  l.audit,
		Now:      testNow,
	})
}

// reannouncedWithOtherBytes is the same intent identifier carrying another
// payload, its hash and bytes consistent with each other: the Hub contradicting
// itself, as opposed to a delivery that fails to match its own hash.
func reannouncedWithOtherBytes(t *testing.T) *transactiondomain.Transaction {
	t.Helper()

	intent := pendingIntent(t)
	intent.Payload = []byte("OTHER-SOLANA-PAYLOAD")

	value := pendingTransaction(t)
	value.IntentBytes = intent.Canonical()
	value.IntentHash = intent.Hash()

	return value
}

// One intent identifier with other bytes, announced after another announcement
// stored the first: the Hub contradicted itself, and the answer is the code the
// worker reports as a terminal conflict.
func TestAnIntentIdentifierReusedAtTheInsertIsRefusedAsAMismatch(t *testing.T) {
	t.Parallel()

	live := newLiveTransactions(t, nil, testNow)
	stored, err := live.announcements(t).Announce(t.Context(), pendingTransaction(t))
	require.NoError(t, err)

	drifted := reannouncedWithOtherBytes(t)

	_, err = live.announcementsBlindToTheIntent(t, viewSet).Announce(t.Context(), drifted)

	require.ErrorIs(t, err, errorz.TransactionImmutableMismatch)
	require.Equal(t, stored.IntentBytes, live.read(t, stored.IntentID).IntentBytes)
	require.Len(t, live.auditEvents(t), 1)
}

// An intent the family refuses, whose identifier another announcement stored
// with other bytes, is a conflict and not an invalid intent.
func TestARefusedIntentLosingItsInsertToOtherBytesIsRefusedAsAMismatch(t *testing.T) {
	t.Parallel()

	live := newLiveTransactions(t, nil, testNow)
	stored, err := live.announcements(t).Announce(t.Context(), pendingTransaction(t))
	require.NoError(t, err)

	drifted := reannouncedWithOtherBytes(t)

	//nolint:exhaustive // the fixture account's format resolves to EVM alone.
	refusing := chain.Set{protocol.FamilyEVM: refusingView{}}

	_, err = live.announcementsBlindToTheIntent(t, refusing).Announce(t.Context(), drifted)

	require.ErrorIs(t, err, errorz.TransactionImmutableMismatch)
	require.NotErrorIs(t, err, transactiondomain.ErrIntentInvalid)
	require.Equal(t, stored.IntentBytes, live.read(t, stored.IntentID).IntentBytes)
}

// An intent the family refuses, whose identical bytes another announcement
// stored first, records nothing and answers as a storage failure: the control
// stays due, and the next delivery meets one row.
func TestARefusedIntentLosingItsInsertToTheSameBytesIsAStorageFailure(t *testing.T) {
	t.Parallel()

	live := newLiveTransactions(t, nil, testNow)
	_, err := live.announcements(t).Announce(t.Context(), pendingTransaction(t))
	require.NoError(t, err)

	//nolint:exhaustive // the fixture account's format resolves to EVM alone.
	refusing := chain.Set{protocol.FamilyEVM: refusingView{}}

	_, err = live.announcementsBlindToTheIntent(t, refusing).Announce(t.Context(), pendingTransaction(t))

	require.ErrorIs(t, err, errorz.StorageFailure)
	require.NotErrorIs(t, err, transactiondomain.ErrIntentInvalid)
	require.NotErrorIs(t, err, errorz.TransactionImmutableMismatch)
	require.Len(t, live.auditEvents(t), 1)
}

// A signing attempt adopted under an identifier that another announcement
// already stored with other input is the Hub contradicting itself. The race
// compares the whole immutable input, the deadline included.
func TestASigningAttemptReusedAtTheInsertIsRefusedAsAMismatch(t *testing.T) {
	t.Parallel()

	live := newLiveTransactions(t, nil, testNow)
	announcements := live.announcements(t)
	approved := live.seedApproved(t, announcements)
	attemptID := ids.AttemptID(uuid.Must(uuid.NewV7()))

	_, err := announcements.AdoptSigning(t.Context(), transactionservice.AdoptionDTO{
		IntentID: approved.IntentID, AttemptID: attemptID,
		RequestBytes: approved.IntentBytes, RequestHash: approved.IntentHash,
		ExpiresAt: testNow().Add(time.Hour),
	})
	require.NoError(t, err)

	blind := transactionservice.NewAnnouncements(transactionservice.AnnouncementsParams{
		Manager:  live.manager,
		Repo:     live.repo,
		Attempts: &blindToTheAttemptOnce{CeremonyAttemptRepo: postgres.NewCeremonyAttemptRepo(live.handle)},
		Accounts: postgres.NewAccountRepo(live.handle),
		Chains:   viewSet,
		Identity: live.identity,
		Auditor:  live.audit,
		Now:      testNow,
	})

	_, err = blind.AdoptSigning(t.Context(), transactionservice.AdoptionDTO{
		IntentID: approved.IntentID, AttemptID: attemptID,
		RequestBytes: approved.IntentBytes, RequestHash: approved.IntentHash,
		ExpiresAt: testNow().Add(2 * time.Hour),
	})

	require.ErrorIs(t, err, errorz.AccountImmutableMismatch)
	require.ErrorIs(t, err, account.ErrAttemptConflict)
}
