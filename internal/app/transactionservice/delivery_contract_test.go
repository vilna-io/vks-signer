package transactionservice_test

import (
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/app/transactionservice"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// The contract this package owes the delivery path — invitationservice's own
// delivery_contract_test.go restated for a signing intent, and for the same
// reason: every other test here stops at one of the two halves, while the
// signer process reaches the row through the announcement half and puts what
// it finds on the wire.
//
// The fakes are this package's own (support_test.go). No database, no process
// and no Hub transport.

// A re-announcement hands back the committed approval, byte for byte, and
// costs nothing.
func TestAReannouncedTransactionHandsBackTheCommittedApprovalUnchanged(t *testing.T) {
	t.Parallel()

	manager := &testManager{}
	repo := &testRepository{manager: manager, item: pendingTransaction(t)}
	identity := newTestIdentity(t, manager)
	auditor := &testAuditor{manager: manager}
	service := testNew(t, testDeps{
		auditor:      auditor,
		domainMapper: transactionservice.NewDomainMapper(),
		identity:     identity,
		manager:      manager,
		repo:         repo,
		respMapper:   transactionservice.NewRespMapper(),
		now:          testNow,
	})
	announcements := transactionservice.NewAnnouncements(transactionservice.AnnouncementsParams{
		Manager:  manager,
		Repo:     repo,
		Attempts: nil,
		Accounts: &testAccounts{value: describedAccount()},
		Chains:   viewSet,
		Identity: identity,
		Auditor:  auditor,
		Now:      testNow,
	})

	decided, err := service.Decide(t.Context(), transactionservice.DecideDTO{
		TransactionID: repo.item.IntentID.UUID(), Decision: string(transactiondomain.DecisionApproved),
	})
	require.NoError(t, err)

	delivered, err := announcements.Announce(t.Context(), pendingTransaction(t))
	require.NoError(t, err)

	require.Equal(t, decided.Item.TransactionID, delivered.IntentID.UUID(),
		"the announcement replaced the intent")
	require.Equal(t, transactiondomain.StateApproved, delivered.State,
		"the announcement reset a decided transaction to pending")
	require.Equal(t, decided.Item.DecisionArtifactHash, delivered.Decision.ArtifactHash,
		"the delivery path was handed an artifact other than the one the decision committed")
	require.Equal(t, artifact.Hash(delivered.Decision.ArtifactBytes), delivered.Decision.ArtifactHash,
		"the stored hash is not over the stored bytes")

	require.Equal(t, 1, identity.signCalls, "the delivery path asked for a second signature")
	require.Equal(t, 1, repo.updateCalls, "the delivery path wrote the decision a second time")
	require.Len(t, auditor.appends, 1, "the delivery path grew the evidence chain")
	require.Equal(t, audit.EventTypeTransactionDecided, auditor.appends[0].eventType,
		"the one recorded event is not the decision's own")

	// And the bytes are still the pair the relay frame carries, decodable into
	// a verifying approval. Without this the assertions above would hold for
	// two identical strings of nonsense.
	pair, err := artifact.Decode(delivered.Decision.ArtifactBytes)
	require.NoError(t, err)

	approval, err := artifacts.DecodeTransactionApproval(pair.Canonical)
	require.NoError(t, err)

	approval.IdentitySignature = pair.IdentitySignature
	require.NoError(t, approval.Verify(identity.public),
		"the delivered pair does not verify as this signer's own approval")
	require.Equal(t, repo.item.IntentHash, approval.IntentHash)
}

// Reusing an intent identifier with different bytes must return a typed
// conflict. Otherwise the worker would retry instead of reporting a terminal
// refusal. The manager's committed approval must remain unchanged.
func TestAnAnnouncementContradictingTheStoredIntentOverwritesNothing(t *testing.T) {
	t.Parallel()

	manager := &testManager{}
	repo := &testRepository{manager: manager, item: pendingTransaction(t)}
	identity := newTestIdentity(t, manager)
	auditor := &testAuditor{manager: manager}
	service := testNew(t, testDeps{
		auditor:      auditor,
		domainMapper: transactionservice.NewDomainMapper(),
		identity:     identity,
		manager:      manager,
		repo:         repo,
		respMapper:   transactionservice.NewRespMapper(),
		now:          testNow,
	})
	announcements := transactionservice.NewAnnouncements(transactionservice.AnnouncementsParams{
		Manager:  manager,
		Repo:     repo,
		Attempts: nil,
		Accounts: &testAccounts{value: describedAccount()},
		Chains:   viewSet,
		Identity: identity,
		Auditor:  auditor,
		Now:      testNow,
	})

	decided, err := service.Decide(t.Context(), transactionservice.DecideDTO{
		TransactionID: repo.item.IntentID.UUID(), Decision: string(transactiondomain.DecisionApproved),
	})
	require.NoError(t, err)

	// A second, DIFFERENT intent under the same identifier — canonical and
	// viewable, so the refusal that answers it is the identifier-reuse rule
	// itself. (The view step runs first and would answer for bytes that do
	// not even decode; that refusal is pinned in view_test.go.)
	contradicting := pendingTransaction(t)
	drifted := pendingIntent(t)
	drifted.Payload = []byte("UNSIGNED-SOLANA-PAYLOAD-FOR-SOMEONE-ELSE")
	contradicting.IntentBytes = drifted.Canonical()
	contradicting.IntentHash = drifted.Hash()

	_, err = announcements.Announce(t.Context(), contradicting)
	require.Error(t, err, "one intent identifier was announced twice with different bytes and accepted")
	require.ErrorIs(
		t,
		err,
		errorz.TransactionImmutableMismatch,
		"the conflict carries no classification the worker could act on",
	)

	require.Equal(t, transactiondomain.StateApproved, repo.item.State,
		"a refused announcement moved the row")
	require.Equal(t, decided.Item.DecisionArtifactHash, repo.item.Decision.ArtifactHash,
		"a refused announcement overwrote the committed decision")
	require.Equal(t, pendingTransaction(t).IntentBytes, repo.item.IntentBytes,
		"a refused announcement overwrote the stored intent")

	require.Equal(t, 1, identity.signCalls, "a refused announcement produced a signature")
	require.Equal(t, 1, repo.updateCalls, "a refused announcement wrote the row")
	require.Len(t, auditor.appends, 1, "a refused announcement grew the evidence chain")
}
