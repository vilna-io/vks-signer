package transactionservice_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/app/transactionservice"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

//nolint:exhaustive,gochecknoglobals // the fixture account's format resolves to EVM alone; a fixture shared by this file.
var refusingSet = chain.Set{protocol.FamilyEVM: quotingRefusal{}}

func TestAnnounceInsertsInsideTheApplicationTransaction(t *testing.T) {
	t.Parallel()

	manager := &testManager{}
	repo := &testRepository{manager: manager}
	auditor := &testAuditor{manager: manager}
	announcements := transactionservice.NewAnnouncements(transactionservice.AnnouncementsParams{
		Manager:  manager,
		Repo:     repo,
		Attempts: nil,
		Accounts: &testAccounts{value: describedAccount()},
		Chains:   viewSet,
		Identity: nil,
		Auditor:  auditor,
		Now:      testNow,
	})

	_, err := announcements.Announce(t.Context(), pendingTransaction(t))
	require.NoError(t, err)
	require.Equal(t, 1, repo.insertCalls)
	require.Equal(t, 1, manager.doCalls)
	require.Len(t, auditor.appends, 1, "a new intent did not record its reception")
}

// A row that is already stored and is NOT a refusal is answered from the
// record, whatever the chain family would say about its bytes today.
//
// The refusal path may not touch it. The row is live -- pending a manager's
// decision -- and telling the Hub the intent is permanently invalid would
// close an intent the manager can still approve, leaving that approval with
// nowhere to go. The family is not asked either: it judged these bytes when
// the row was written, and its answer is already stored beside them.
func TestAnnouncingAStoredLiveIntentIsAnsweredFromTheRowNotRefused(t *testing.T) {
	t.Parallel()

	manager := &testManager{}
	stored := pendingTransaction(t)
	repo := &testRepository{manager: manager, item: stored}
	auditor := &testAuditor{manager: manager}
	announcements := transactionservice.NewAnnouncements(transactionservice.AnnouncementsParams{
		Manager:  manager,
		Repo:     repo,
		Attempts: nil,
		Accounts: &testAccounts{value: describedAccount()},
		Chains:   refusingSet,
		Identity: nil,
		Auditor:  auditor,
		Now:      testNow,
	})

	value, err := announcements.Announce(t.Context(), pendingTransaction(t))
	require.NoError(t, err, "a stored live intent was refused")
	require.Equal(t, transactiondomain.StatePendingDecision, value.State)
	require.Equal(t, stored.IntentHash, value.IntentHash)

	require.Zero(t, repo.insertCalls, "a stored intent was inserted again")
	require.False(t, repo.item.RefusedAtIngress(), "a live row was moved to the terminal state")
	require.Empty(t, auditor.appends, "a redelivery grew the evidence chain")
}

// racingRepository is the one thing that can reach recordRefusal's !inserted
// branch: a second announcement of the same intent that commits between this
// call's record lookup and its insert. The lookup finds nothing, and the
// insert then converges on somebody else's row.
type racingRepository struct {
	*testRepository

	looked bool
}

func (r *racingRepository) GetByIntentID(
	ctx context.Context, intentID ids.IntentID,
) (*transactiondomain.Transaction, error) {
	if !r.looked {
		r.looked = true

		//nolint:nilnil // the lookup runs before the other writer commits.
		return nil, nil
	}

	return r.testRepository.GetByIntentID(ctx, intentID)
}

func (*racingRepository) Insert(context.Context, *transactiondomain.Transaction) (bool, error) {
	return false, nil
}

// A refusal that recorded nothing does not answer INTENT_INVALID.
//
// The wire code is a claim about the intent, and this branch has no ground
// for it: the row under that identifier is somebody else's write and is live.
// Answering the storage class instead leaves the control due, so the next
// delivery meets one row and settles it, and the discrepancy stays visible.
func TestARefusalThatRecordedNothingIsAnsweredAsStorageNotAsAnInvalidIntent(t *testing.T) {
	t.Parallel()

	manager := &testManager{}
	repo := &racingRepository{
		testRepository: &testRepository{manager: manager, item: pendingTransaction(t)},
		looked:         false,
	}
	auditor := &testAuditor{manager: manager}
	announcements := transactionservice.NewAnnouncements(transactionservice.AnnouncementsParams{
		Manager:  manager,
		Repo:     repo,
		Attempts: nil,
		Accounts: &testAccounts{value: describedAccount()},
		Chains:   refusingSet,
		Identity: nil,
		Auditor:  auditor,
		Now:      testNow,
	})

	_, err := announcements.Announce(t.Context(), pendingTransaction(t))

	require.ErrorIs(t, err, errorz.StorageFailure)
	require.NotErrorIs(t, err, transactiondomain.ErrIntentInvalid,
		"a refusal that recorded nothing told the Hub the intent is permanently invalid")
	require.False(t, repo.item.RefusedAtIngress(),
		"a row this call did not create was moved terminal")
	require.Empty(t, auditor.appends, "a refusal that recorded nothing grew the evidence chain")
}
