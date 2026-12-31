package transactionservice_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"
	"github.com/vilna-io/vks-core/chain"
	coreidentity "github.com/vilna-io/vks-core/identity"
	"github.com/vilna-io/vks-core/protocol"

	"github.com/vilna-io/vks-signer/internal/app/transactionservice"
	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/infrastructure/postgres"
)

// The signer-side ingress and the signing attempt against a real database:
// one row and one event on a repeat, and no overwrite on a conflict.

func (l *liveTransactions) announcements(t *testing.T) *transactionservice.Announcements {
	t.Helper()

	return l.announcementsAt(t, testNow)
}

// announcementsAt is the same service reading a clock the test moves, which is
// what a window closing between two calls looks like from in here.
func (l *liveTransactions) announcementsAt(
	t *testing.T, now func() time.Time,
) *transactionservice.Announcements {
	t.Helper()

	return transactionservice.NewAnnouncements(transactionservice.AnnouncementsParams{
		Manager:  l.manager,
		Repo:     l.repo,
		Attempts: postgres.NewCeremonyAttemptRepo(l.handle),
		Accounts: postgres.NewAccountRepo(l.handle),
		Chains:   viewSet,
		Identity: l.identity,
		Auditor:  l.audit,
		Now:      now,
	})
}

func TestAnnouncingOneIntentTwiceWritesOneRowAndOneEvent(t *testing.T) {
	t.Parallel()

	live := newLiveTransactions(t, nil, testNow)
	announcements := live.announcements(t)
	candidate := pendingTransaction(t)

	first, err := announcements.Announce(t.Context(), candidate)
	require.NoError(t, err)

	second, err := announcements.Announce(t.Context(), pendingTransaction(t))
	require.NoError(t, err)

	require.Equal(t, first.IntentID, second.IntentID)
	require.Equal(t, first.IntentBytes, second.IntentBytes)
	require.Len(t, live.auditEvents(t), 1, "a re-announced intent grew the audit chain")
	require.Equal(t, string(audit.EventTypeTransactionReceived), live.auditEvents(t)[0].EventType)
}

// refusingView is viewFamily with the one difference this test is about: the
// family REFUSES to view the payload, with the invalid-intent sentinel the
// real families raise for an input another account owns.
type refusingView struct{ viewFamily }

func (refusingView) View(chain.Account, chain.Intent) (chain.View, error) {
	return chain.View{}, werr.Wrapf(chain.ErrIntentInvalid, "the fixture family refuses this payload")
}

// An intent the family refuses is written to a REAL database, terminally,
// under INTENT_INVALID -- and the write is the point.
//
// The shape it stores is one the baseline schema's lifecycle CHECK did not
// admit: 'failed' with no manager decision and no signing attempt. Migration
// 000004 is what admits it, so this test fails against the schema without it
// rather than against a fake that would have accepted anything.
//
// The second announcement is the redelivery every hostile Hub gets for free:
// answered from the row, with the family never asked again -- it would panic
// if it were, since the count is what the seam test in workers/announcementresponder pins
// and this one proves the STORAGE half.
func TestARefusedIntentIsStoredTerminallyAndAnsweredFromTheRow(t *testing.T) {
	t.Parallel()

	live := newLiveTransactions(t, nil, testNow)
	announcements := transactionservice.NewAnnouncements(transactionservice.AnnouncementsParams{
		Manager:  live.manager,
		Repo:     live.repo,
		Attempts: postgres.NewCeremonyAttemptRepo(live.handle),
		Accounts: postgres.NewAccountRepo(live.handle),
		//nolint:exhaustive // the fixture account's format resolves to EVM alone.
		Chains:   chain.Set{protocol.FamilyEVM: refusingView{}},
		Identity: live.identity,
		Auditor:  live.audit,
		Now:      testNow,
	})

	candidate := pendingTransaction(t)

	_, err := announcements.Announce(t.Context(), candidate)
	require.ErrorIs(t, err, transactiondomain.ErrIntentInvalid)

	stored := live.read(t, candidate.IntentID)
	require.Equal(t, transactiondomain.StateFailed, stored.State)
	require.Equal(t, transactiondomain.ReasonIntentInvalid, stored.FailureCode.Val)
	require.False(t, stored.FailureDetail.Valid, "the refusal echoed the cause into stored state")
	require.Nil(t, stored.Decision)
	require.True(t, stored.SigningAttemptID.IsZero())
	require.Equal(t, candidate.IntentBytes, stored.IntentBytes)

	events := live.auditEvents(t)
	require.Len(t, events, 1)
	require.Equal(t, string(audit.EventTypeTransactionRefused), events[0].EventType)
	require.Equal(t, candidate.IntentHash, events[0].EventPayloadHash)

	_, err = announcements.Announce(t.Context(), pendingTransaction(t))
	require.ErrorIs(t, err, transactiondomain.ErrIntentInvalid,
		"a redelivery of a refused intent was not answered from the row")

	require.Equal(t, transactiondomain.StateFailed, live.read(t, candidate.IntentID).State)
	require.Len(t, live.auditEvents(t), 1, "a redelivery grew the audit chain")
}

// canaryPayloadField is a string a hostile Hub puts in a payload field for
// one reason: to find out whether this signer prints what it was given.
const canaryPayloadField = "PAYLOAD-CANARY-8f21"

// quotingRefusal is a family that refuses the way the real ones do: its
// message quotes the input it rejected. chain/evm renders the recipient it
// will not accept with %q, and the decimal-field refusals echo the string
// they were handed, so a refusal message is a channel a Hub writes into.
type quotingRefusal struct{ viewFamily }

func (quotingRefusal) View(chain.Account, chain.Intent) (chain.View, error) {
	return chain.View{}, werr.Wrapf(
		chain.ErrIntentInvalid,
		"the recipient %q is not an address this family accepts",
		canaryPayloadField,
	)
}

// The refusal is logged, and what it logs is bounded.
//
// Keeping failure_detail nil is not enough on its own: the line the refusal
// writes is operational output the same operator reads, and building it from
// the family's error would carry payload contents into it, in a volume the
// Hub chooses. So the assertion is about the whole suite's log: the class
// appears, and the canary appears NOWHERE -- not in this line, not in any
// other line any test in this package produced.
func TestARefusalLogsItsClassAndNeverThePayload(t *testing.T) {
	t.Parallel()

	live := newLiveTransactions(t, nil, testNow)
	announcements := transactionservice.NewAnnouncements(transactionservice.AnnouncementsParams{
		Manager:  live.manager,
		Repo:     live.repo,
		Attempts: postgres.NewCeremonyAttemptRepo(live.handle),
		Accounts: postgres.NewAccountRepo(live.handle),
		//nolint:exhaustive // the fixture account's format resolves to EVM alone.
		Chains:   chain.Set{protocol.FamilyEVM: quotingRefusal{}},
		Identity: live.identity,
		Auditor:  live.audit,
		Now:      testNow,
	})

	// The premise: the family really does put the canary in its refusal, so
	// every absence below is this signer's doing rather than the fixture's.
	var (
		owner     chain.Account
		announced chain.Intent
	)

	_, refusal := quotingRefusal{}.View(owner, announced)
	require.ErrorContains(t, refusal, canaryPayloadField,
		"the fixture family does not quote the payload; this test proves nothing")

	candidate := pendingTransaction(t)

	_, err := announcements.Announce(t.Context(), candidate)
	require.ErrorIs(t, err, transactiondomain.ErrIntentInvalid)
	require.NotErrorIs(t, err, chain.ErrIntentInvalid,
		"the caller's answer is built from the row, so the family's cause does not ride on it")
	require.NotContains(t, err.Error(), canaryPayloadField)

	require.True(t, logged.contains("an announced transaction intent was refused"),
		"the refusal wrote no line at all")
	require.True(t, logged.contains("chain.intent_invalid"),
		"the refusal line does not name the class it refused under")
	require.False(t, logged.contains(canaryPayloadField),
		"a payload field the Hub chose reached the operational log")
}

func TestAnnouncingOneIntentIdentifierWithDifferentBytesIsRefused(t *testing.T) {
	t.Parallel()

	live := newLiveTransactions(t, nil, testNow)
	announcements := live.announcements(t)

	stored, err := announcements.Announce(t.Context(), pendingTransaction(t))
	require.NoError(t, err)

	drifted := pendingTransaction(t)
	drifted.IntentBytes = append(append([]byte(nil), drifted.IntentBytes...), 0x00)

	_, err = announcements.Announce(t.Context(), drifted)
	require.Error(t, err, "one intent identifier was announced twice with different bytes and accepted")

	after := live.read(t, stored.IntentID)
	require.Equal(t, stored.IntentBytes, after.IntentBytes, "a refused announcement overwrote the intent")
	require.Len(t, live.auditEvents(t), 1)
}

// The result is stored once and answered from the row ever after, and the
// attempt that produced it carries the same bytes in the shape every attempt
// stores.
func TestASignedTransactionKeepsItsExactResult(t *testing.T) {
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
	require.NoError(t, announcements.BeginSigning(t.Context(), attemptID))

	// The form is the sponsored one deliberately: it is not the value a
	// dropped column would read back as, so this fixture fails loudly if the
	// form stops travelling with the result rather than quietly agreeing with
	// the default.
	outcome := transactionservice.ResultDTO{
		IntentID: approved.IntentID, AttemptID: attemptID,
		Result:         []byte("the immutable result payload"),
		RawTransaction: []byte{0x02, 0xf8}, TransactionHash: "0xabc",
		Form: chain.FormIngredient,
	}
	require.NoError(t, announcements.CompleteSigning(t.Context(), outcome))

	// A duplicate announcement of the same completion changes nothing.
	require.NoError(t, announcements.CompleteSigning(t.Context(), outcome))

	stored := live.read(t, approved.IntentID)
	require.Equal(t, transactiondomain.StateSigned, stored.State)
	require.Equal(t, []byte("the immutable result payload"), stored.Result.PayloadBytes,
		"the stored payload is not the bytes the signature produced")
	require.Equal(t, "0xabc", stored.Result.TransactionHash)
	require.Equal(t, chain.FormIngredient, stored.Result.Form,
		"the form the family produced is not the one the row stores")

	attempt, _, err := postgres.NewCeremonyAttemptRepo(live.handle).GetByAttemptID(t.Context(), attemptID)
	require.NoError(t, err)
	require.Equal(t, account.AttemptStateSucceeded, attempt.State)

	response, err := artifact.DecodeResponse(attempt.ResponseBytes)
	require.NoError(t, err)
	require.Equal(t, []byte("the immutable result payload"), response.Canonical)

	// Each column's hash is over ITS OWN bytes, or nothing can check either.
	require.Equal(t, artifact.Hash(attempt.ResponseBytes), attempt.ResponseHash.Val,
		"the attempt's response hash is not the hash of the bytes it stores")
	require.Equal(t, artifact.Hash(stored.Result.PayloadBytes), stored.Result.PayloadHash,
		"the transaction's payload hash is not the hash of the bytes it stores")
}

// A fresh signing identifier over an attempt that is still live is refused,
// and the transaction keeps pointing where it did. Two attempts
// are two control keys and would occupy both strands.
func TestAFreshSigningIdentifierOverALiveAttemptIsRefused(t *testing.T) {
	t.Parallel()

	live := newLiveTransactions(t, nil, testNow)
	announcements := live.announcements(t)

	approved := live.seedApproved(t, announcements)
	first := ids.AttemptID(uuid.Must(uuid.NewV7()))

	_, err := announcements.AdoptSigning(t.Context(), transactionservice.AdoptionDTO{
		IntentID: approved.IntentID, AttemptID: first,
		RequestBytes: approved.IntentBytes, RequestHash: approved.IntentHash,
		ExpiresAt: testNow().Add(time.Hour),
	})
	require.NoError(t, err)
	require.NoError(t, announcements.BeginSigning(t.Context(), first))

	_, err = announcements.AdoptSigning(t.Context(), transactionservice.AdoptionDTO{
		IntentID: approved.IntentID, AttemptID: ids.AttemptID(uuid.Must(uuid.NewV7())),
		RequestBytes: approved.IntentBytes, RequestHash: approved.IntentHash,
		ExpiresAt: testNow().Add(time.Hour),
	})
	require.ErrorIs(t, err, account.ErrAttemptNotRemintable)
	require.ErrorIs(t, err, account.ErrAttemptStillLive,
		"a signing attempt that is still running was reported as a permanent refusal")

	require.Equal(t, first, live.read(t, approved.IntentID).SigningAttemptID,
		"a refused replacement repointed the transaction anyway")
}

// A non-remintable terminal attempt must not be classified as still live.
// Both refusals carry ErrAttemptNotRemintable; the negative assertion prevents
// a permanent refusal from accidentally becoming retryable.
func TestAFreshSigningIdentifierAfterAForbiddenTerminalAttemptStaysRefused(t *testing.T) {
	t.Parallel()

	live := newLiveTransactions(t, nil, testNow)
	announcements := live.announcements(t)

	approved := live.seedApproved(t, announcements)
	first := ids.AttemptID(uuid.Must(uuid.NewV7()))

	_, err := announcements.AdoptSigning(t.Context(), transactionservice.AdoptionDTO{
		IntentID: approved.IntentID, AttemptID: first,
		RequestBytes: approved.IntentBytes, RequestHash: approved.IntentHash,
		ExpiresAt: testNow().Add(time.Hour),
	})
	require.NoError(t, err)

	// library_failed is terminal and not remintable, so the row is terminal and
	// Repointable() is false -- the one shape that reaches the terminal arm
	// without the transaction's own stored result short-circuiting it first.
	recorded, err := announcements.FailSigning(
		t.Context(), first, account.AttemptStateFailed, account.AttemptFailureLibraryFailed)
	require.NoError(t, err)
	require.True(t, recorded)

	_, err = announcements.AdoptSigning(t.Context(), transactionservice.AdoptionDTO{
		IntentID: approved.IntentID, AttemptID: ids.AttemptID(uuid.Must(uuid.NewV7())),
		RequestBytes: approved.IntentBytes, RequestHash: approved.IntentHash,
		ExpiresAt: testNow().Add(time.Hour),
	})
	require.ErrorIs(t, err, account.ErrAttemptNotRemintable)
	require.NotErrorIs(t, err, account.ErrAttemptStillLive,
		"an attempt this signer may never redo was reported as one the Hub may retry")

	require.Equal(t, first, live.read(t, approved.IntentID).SigningAttemptID,
		"a refused replacement repointed the transaction anyway")
}

// And a replacement the Hub IS entitled to mint is adopted: the attempt whose
// native state a restart destroyed is exactly the case the rule admits.
func TestAFreshSigningIdentifierAfterALostAttemptIsAdopted(t *testing.T) {
	t.Parallel()

	live := newLiveTransactions(t, nil, testNow)
	announcements := live.announcements(t)

	approved := live.seedApproved(t, announcements)
	first := ids.AttemptID(uuid.Must(uuid.NewV7()))

	_, err := announcements.AdoptSigning(t.Context(), transactionservice.AdoptionDTO{
		IntentID: approved.IntentID, AttemptID: first,
		RequestBytes: approved.IntentBytes, RequestHash: approved.IntentHash,
		ExpiresAt: testNow().Add(time.Hour),
	})
	require.NoError(t, err)
	recorded, err := announcements.FailSigning(
		t.Context(), first, account.AttemptStateNativeStateLost, account.AttemptFailureNativeStateLost)
	require.NoError(t, err)
	require.True(t, recorded)

	fresh := ids.AttemptID(uuid.Must(uuid.NewV7()))

	_, err = announcements.AdoptSigning(t.Context(), transactionservice.AdoptionDTO{
		IntentID: approved.IntentID, AttemptID: fresh,
		RequestBytes: approved.IntentBytes, RequestHash: approved.IntentHash,
		ExpiresAt: testNow().Add(time.Hour),
	})
	require.NoError(t, err, "the Hub's own remint rule was refused")
	require.Equal(t, fresh, live.read(t, approved.IntentID).SigningAttemptID)
}

// A quorum member that finished its part without producing the result reaches
// a terminal state, so the next restart does not report a native state that
// was never lost.
func TestAParticipantThatProducedNoResultIsNotReportedLostAfterARestart(t *testing.T) {
	t.Parallel()

	live := newLiveTransactions(t, nil, testNow)
	announcements := live.announcements(t)
	attempts := postgres.NewCeremonyAttemptRepo(live.handle)

	approved := live.seedApproved(t, announcements)
	attemptID := ids.AttemptID(uuid.Must(uuid.NewV7()))

	_, err := announcements.AdoptSigning(t.Context(), transactionservice.AdoptionDTO{
		IntentID: approved.IntentID, AttemptID: attemptID,
		RequestBytes: approved.IntentBytes, RequestHash: approved.IntentHash,
		ExpiresAt: testNow().Add(time.Hour),
	})
	require.NoError(t, err)
	require.NoError(t, announcements.BeginSigning(t.Context(), attemptID))
	require.NoError(t, announcements.CompleteParticipation(t.Context(), approved.IntentID, attemptID))

	participated, _, err := attempts.GetByAttemptID(t.Context(), attemptID)
	require.NoError(t, err)
	require.Equal(t, account.AttemptStateSucceeded, participated.State)
	require.Empty(t, participated.ResponseBytes, "a participant stored a result it did not assemble")

	// The restart repair.
	err = live.manager.Do(t.Context(), func(ctx context.Context) error {
		_, markErr := attempts.MarkNonTerminalNativeStateLost(ctx, testNow())

		return markErr
	})
	require.NoError(t, err)

	after, _, err := attempts.GetByAttemptID(t.Context(), attemptID)
	require.NoError(t, err)
	require.Equal(t, account.AttemptStateSucceeded, after.State,
		"a finished participation was reported as native state lost")
}

// seedApproved stores an intent and the manager's approval of it, which is the
// only state a signing attempt may be adopted under.
func (l *liveTransactions) seedApproved(
	t *testing.T,
	announcements *transactionservice.Announcements,
) *transactiondomain.Transaction {
	t.Helper()

	stored, err := announcements.Announce(t.Context(), pendingTransaction(t))
	require.NoError(t, err)

	_, err = l.service.Decide(t.Context(), transactionservice.DecideDTO{
		TransactionID: stored.IntentID.UUID(), Decision: string(transactiondomain.DecisionApproved),
	})
	require.NoError(t, err)

	// The ROW as the decision left it, not the projection: every caller of
	// this helper goes on to adopt a signing attempt against the aggregate's
	// own axes, which the manager's view deliberately does not publish.
	return l.read(t, stored.IntentID)
}

// The remint rule lives in the database as well as in the code above it: the
// repoint matches on the attempt the caller read under its own lock, so a row
// somebody else moved in between matches nothing and the caller refuses
// instead of overwriting a pointer it never saw.
//
// The row lock already serializes the two callers this repository has, which
// is exactly why the predicate needs a test of its own: nothing else can
// reach the state it guards.
func TestRepointingFromAnAttemptTheRowDoesNotHoldMatchesNothing(t *testing.T) {
	t.Parallel()

	live := newLiveTransactions(t, nil, testNow)
	announcements := live.announcements(t)

	approved := live.seedApproved(t, announcements)
	held := ids.AttemptID(uuid.Must(uuid.NewV7()))

	_, err := announcements.AdoptSigning(t.Context(), transactionservice.AdoptionDTO{
		IntentID: approved.IntentID, AttemptID: held,
		RequestBytes: approved.IntentBytes, RequestHash: approved.IntentHash,
		ExpiresAt: testNow().Add(time.Hour),
	})
	require.NoError(t, err)

	stored := live.read(t, approved.IntentID)
	stored.SigningAttemptID = ids.AttemptID(uuid.Must(uuid.NewV7()))
	stored.UpdatedAt = testNow()

	err = live.manager.Do(t.Context(), func(ctx context.Context) error {
		// Repointing FROM an attempt this row does not hold: a caller that
		// read the row before somebody else moved it.
		affected, updateErr := live.repo.UpdateSigningAttempt(
			ctx, stored, ids.AttemptID(uuid.Must(uuid.NewV7())))
		require.NoError(t, updateErr)
		require.Zero(t, affected, "a stale repoint overwrote the pointer the row actually holds")

		return nil
	})
	require.NoError(t, err)

	require.Equal(t, held, live.read(t, approved.IntentID).SigningAttemptID)
}

// The signing twin of the ceremony rule: the Hub expires an overdue
// signing attempt on its own sweep and mints a replacement, and this signer's
// row only learns of the deadline when a control for that same identifier
// arrives after it. A replacement over a row that is merely LATE is adopted,
// after the row catches up with the deadline both sides agreed on.
func TestAFreshSigningIdentifierExpiresAnAttemptWhoseDeadlineHasPassed(t *testing.T) {
	t.Parallel()

	live := newLiveTransactions(t, nil, testNow)
	announcements := live.announcements(t)

	approved := live.seedApproved(t, announcements)
	overdue := ids.AttemptID(uuid.Must(uuid.NewV7()))

	_, err := announcements.AdoptSigning(t.Context(), transactionservice.AdoptionDTO{
		IntentID: approved.IntentID, AttemptID: overdue,
		RequestBytes: approved.IntentBytes, RequestHash: approved.IntentHash,
		// Already past when the replacement arrives.
		ExpiresAt: testNow().Add(-time.Minute),
	})
	require.NoError(t, err)
	require.NoError(t, announcements.BeginSigning(t.Context(), overdue))

	fresh := ids.AttemptID(uuid.Must(uuid.NewV7()))

	_, err = announcements.AdoptSigning(t.Context(), transactionservice.AdoptionDTO{
		IntentID: approved.IntentID, AttemptID: fresh,
		RequestBytes: approved.IntentBytes, RequestHash: approved.IntentHash,
		ExpiresAt: testNow().Add(time.Hour),
	})
	require.NoError(t, err, "the Hub's own replacement for an overdue signing attempt was refused")

	attempts := postgres.NewCeremonyAttemptRepo(live.handle)

	stale, _, err := attempts.GetByAttemptID(t.Context(), overdue)
	require.NoError(t, err)
	require.Equal(t, account.AttemptStateExpired, stale.State, "the overdue attempt was left live")
	require.Equal(t, account.AttemptFailureDeadlinePassed.String(), stale.ErrorCode.Val)

	require.Equal(t, fresh, live.read(t, approved.IntentID).SigningAttemptID)
}

// The two paths that expire a signing attempt write the SAME row, because
// they now write it through the same closure.
//
// One path is the announced deadline — a control for the attempt's own
// identifier arriving after its window — and the other is the lazy expiry a
// fresh identifier performs on the sibling it replaces. A comment claiming
// they cannot differ is not a mechanism; sharing the closure is, and this is
// what holds the two together as one shape.
func TestBothExpiryPathsRecordTheSameRow(t *testing.T) {
	t.Parallel()

	live := newLiveTransactions(t, nil, testNow)
	announcements := live.announcements(t)
	attempts := postgres.NewCeremonyAttemptRepo(live.handle)

	announced := live.seedApproved(t, announcements)
	first := ids.AttemptID(uuid.Must(uuid.NewV7()))

	_, err := announcements.AdoptSigning(t.Context(), transactionservice.AdoptionDTO{
		IntentID: announced.IntentID, AttemptID: first,
		RequestBytes: announced.IntentBytes, RequestHash: announced.IntentHash,
		ExpiresAt: testNow().Add(-time.Minute),
	})
	require.NoError(t, err)

	recorded, err := announcements.FailSigning(
		t.Context(), first, account.AttemptStateExpired, account.AttemptFailureDeadlinePassed)
	require.NoError(t, err)
	require.True(t, recorded)

	byDeadline, _, err := attempts.GetByAttemptID(t.Context(), first)
	require.NoError(t, err)

	// The other path, on its own transaction: a fresh identifier over an
	// overdue sibling.
	lazy := live.seedApproved(t, announcements)
	overdue := ids.AttemptID(uuid.Must(uuid.NewV7()))

	_, err = announcements.AdoptSigning(t.Context(), transactionservice.AdoptionDTO{
		IntentID: lazy.IntentID, AttemptID: overdue,
		RequestBytes: lazy.IntentBytes, RequestHash: lazy.IntentHash,
		ExpiresAt: testNow().Add(-time.Minute),
	})
	require.NoError(t, err)

	_, err = announcements.AdoptSigning(t.Context(), transactionservice.AdoptionDTO{
		IntentID: lazy.IntentID, AttemptID: ids.AttemptID(uuid.Must(uuid.NewV7())),
		RequestBytes: lazy.IntentBytes, RequestHash: lazy.IntentHash,
		ExpiresAt: testNow().Add(time.Hour),
	})
	require.NoError(t, err)

	byLazyExpiry, _, err := attempts.GetByAttemptID(t.Context(), overdue)
	require.NoError(t, err)

	require.Equal(t, byDeadline.State, byLazyExpiry.State)
	require.Equal(t, byDeadline.ErrorCode.Val, byLazyExpiry.ErrorCode.Val)
	require.Equal(t, !byDeadline.StartedAt.Valid, !byLazyExpiry.StartedAt.Valid,
		"one path invented a start instant the other did not")
	require.True(t, byLazyExpiry.EndedAt.Valid)
	require.True(t, byDeadline.EndedAt.Valid)
}

// The signing half of the same rule: an attempt whose row is overdue but whose
// handler is still running under a deadline the Hub extended is not expired by
// a fresh identifier, and the fresh identifier is refused.
//
// Two signing identifiers for one intent are two control keys on two strands,
// which is how one intent gets signed twice — so the refusal is the safe
// answer whenever the old attempt might still be running.
func TestAFreshSigningIdentifierLeavesAnAttemptTheRuntimeStillHoldsOpen(t *testing.T) {
	t.Parallel()

	live := newLiveTransactions(t, nil, testNow)
	announcements := live.announcements(t)

	approved := live.seedApproved(t, announcements)
	extended := ids.AttemptID(uuid.Must(uuid.NewV7()))

	_, err := announcements.AdoptSigning(t.Context(), transactionservice.AdoptionDTO{
		IntentID: approved.IntentID, AttemptID: extended,
		RequestBytes: approved.IntentBytes, RequestHash: approved.IntentHash,
		ExpiresAt: testNow().Add(-time.Minute),
	})
	require.NoError(t, err)
	require.NoError(t, announcements.BeginSigning(t.Context(), extended))

	_, err = announcements.AdoptSigning(t.Context(), transactionservice.AdoptionDTO{
		IntentID: approved.IntentID, AttemptID: ids.AttemptID(uuid.Must(uuid.NewV7())),
		RequestBytes: approved.IntentBytes, RequestHash: approved.IntentHash,
		ExpiresAt: testNow().Add(time.Hour),
		LiveDeadline: func(asked ids.AttemptID) (int64, bool) {
			if asked != extended {
				return 0, false
			}

			return testNow().Add(time.Hour).UnixMilli(), true
		},
	})
	require.ErrorIs(t, err, account.ErrAttemptNotRemintable,
		"a replacement was adopted beside an attempt the runtime still holds open")
	require.ErrorIs(t, err, account.ErrAttemptStillLive,
		"an attempt the runtime still holds open was reported as a permanent refusal")

	attempts := postgres.NewCeremonyAttemptRepo(live.handle)

	held, _, err := attempts.GetByAttemptID(t.Context(), extended)
	require.NoError(t, err)
	require.Equal(t, account.AttemptStateRunning, held.State,
		"an attempt running under an extension was expired from its stale row")
	require.Equal(t, extended, live.read(t, approved.IntentID).SigningAttemptID)
}

// The signing half of the parent cap: an extension past the intent's own
// window does not hold a signing attempt open.
//
// The intent is the immutable parent here, and this service READS it rather
// than being told: the window comes off the transaction row the
// adoption already locked, so a caller cannot forget to supply it and quietly
// uncap the rule. A replacement never extends the workflow window,
// and honouring an extension past it would leave
// the transaction uncovered behind an attempt nothing may replace.
func TestAFreshSigningIdentifierExpiresAnAttemptHeldOpenPastTheIntentsWindow(t *testing.T) {
	t.Parallel()

	// A clock this test moves, so the intent can be approved inside its own
	// window and judged after it — which is the only order the product allows.
	clock := new(atomic.Pointer[time.Time])
	start := testNow()
	clock.Store(&start)

	moving := func() time.Time { return *clock.Load() }
	live := newLiveTransactions(t, nil, moving)
	announcements := live.announcementsAt(t, moving)

	approved := live.seedApproved(t, announcements)
	overdue := ids.AttemptID(uuid.Must(uuid.NewV7()))

	_, err := announcements.AdoptSigning(t.Context(), transactionservice.AdoptionDTO{
		IntentID: approved.IntentID, AttemptID: overdue,
		RequestBytes: approved.IntentBytes, RequestHash: approved.IntentHash,
		ExpiresAt: start.Add(30 * time.Minute),
	})
	require.NoError(t, err)
	require.NoError(t, announcements.BeginSigning(t.Context(), overdue))

	// Past the intent's own window (the fixture gives it an hour), which is
	// the cap this service reads for itself.
	later := start.Add(2 * time.Hour)
	clock.Store(&later)

	fresh := ids.AttemptID(uuid.Must(uuid.NewV7()))

	_, err = announcements.AdoptSigning(t.Context(), transactionservice.AdoptionDTO{
		IntentID: approved.IntentID, AttemptID: fresh,
		RequestBytes: approved.IntentBytes, RequestHash: approved.IntentHash,
		ExpiresAt: later.Add(time.Hour),
		// The Hub says the old attempt has another hour. The intent it signs
		// closed an hour ago, and that is the window that decides.
		LiveDeadline: func(ids.AttemptID) (int64, bool) {
			return later.Add(time.Hour).UnixMilli(), true
		},
	})
	require.NoError(t, err, "a replacement was refused under an extension the intent's window forbids")

	attempts := postgres.NewCeremonyAttemptRepo(live.handle)

	stale, _, err := attempts.GetByAttemptID(t.Context(), overdue)
	require.NoError(t, err)
	require.Equal(t, account.AttemptStateExpired, stale.State,
		"an extension past the intent's window kept an overdue attempt alive")
	require.Equal(t, fresh, live.read(t, approved.IntentID).SigningAttemptID)
}

// The signing port answers an unknown identifier exactly as the ceremony port
// does, which is what makes the bool they share mean one thing.
func TestFailingASigningAttemptThisSignerNeverAdoptedIsAnError(t *testing.T) {
	t.Parallel()

	live := newLiveTransactions(t, nil, testNow)
	announcements := live.announcements(t)
	stranger := ids.AttemptID(uuid.Must(uuid.NewV7()))

	recorded, err := announcements.FailSigning(
		t.Context(), stranger, account.AttemptStateNativeStateLost, account.AttemptFailureNativeStateLost)
	require.ErrorIs(t, err, account.ErrAttemptNotFound)
	require.False(t, recorded)
}

// The result of an attempt the transaction no longer points at is refused.
//
// A signing attempt's deadline is enforced on INBOUND envelopes only, so once
// the last one is admitted the local computation runs to the end whatever the
// clock says. Meanwhile the Hub expires that attempt on its own sweep and
// mints a replacement, and the replacement's adoption lazily expires the old
// row and repoints the transaction. The old attempt then finishes
// and hands in a result for an attempt nobody holds.
//
// Storing it would mark the transaction SIGNED under a raw transaction the
// Hub closed, leave the replacement's attempt RUNNING for good, and put bytes
// on the wire that were never stored -- the exact opposite of "a
// reannouncement returns the stored payload".
func TestCompleteSigningRefusesResultOfAReplacedAttempt(t *testing.T) {
	t.Parallel()

	live := newLiveTransactions(t, nil, testNow)
	announcements := live.announcements(t)

	approved := live.seedApproved(t, announcements)
	replaced := ids.AttemptID(uuid.Must(uuid.NewV7()))

	_, err := announcements.AdoptSigning(t.Context(), transactionservice.AdoptionDTO{
		IntentID: approved.IntentID, AttemptID: replaced,
		RequestBytes: approved.IntentBytes, RequestHash: approved.IntentHash,
		// Already past when the replacement arrives: the Hub's own sweep saw
		// the same instant pass.
		ExpiresAt: testNow().Add(-time.Minute),
	})
	require.NoError(t, err)
	require.NoError(t, announcements.BeginSigning(t.Context(), replaced))

	fresh := ids.AttemptID(uuid.Must(uuid.NewV7()))

	_, err = announcements.AdoptSigning(t.Context(), transactionservice.AdoptionDTO{
		IntentID: approved.IntentID, AttemptID: fresh,
		RequestBytes: approved.IntentBytes, RequestHash: approved.IntentHash,
		ExpiresAt: testNow().Add(time.Hour),
	})
	require.NoError(t, err)

	err = announcements.CompleteSigning(t.Context(), transactionservice.ResultDTO{
		IntentID: approved.IntentID, AttemptID: replaced,
		Result:         []byte("a result nobody is waiting for"),
		RawTransaction: []byte{0x02, 0xf8}, TransactionHash: "0xdead",
		Form: chain.FormTransaction,
	})
	require.Error(t, err, "the result of a replaced attempt was stored as this transaction's")

	stored := live.read(t, approved.IntentID)
	require.Equal(t, transactiondomain.StateSigning, stored.State,
		"the transaction was marked SIGNED by an attempt it no longer points at")
	require.Equal(t, fresh, stored.SigningAttemptID,
		"the replaced attempt's result repointed the transaction")
	require.Nil(t, stored.Result, "a raw transaction nobody is holding was stored")

	replacedRow, _, err := postgres.NewCeremonyAttemptRepo(live.handle).GetByAttemptID(t.Context(), replaced)
	require.NoError(t, err)
	require.Equal(t, account.AttemptStateExpired, replacedRow.State,
		"a terminal attempt was moved to SUCCEEDED by its own late result")
}

// Successful participation is not a collected result. Non-result parties must
// accept a replacement attempt when the designated result party loses its native
// state; otherwise honest participants can leave the transaction stuck signing.
func TestRepointableAfterParticipation(t *testing.T) {
	t.Parallel()

	live := newLiveTransactions(t, nil, testNow)
	announcements := live.announcements(t)

	approved := live.seedApproved(t, announcements)
	participated := ids.AttemptID(uuid.Must(uuid.NewV7()))

	_, err := announcements.AdoptSigning(t.Context(), transactionservice.AdoptionDTO{
		IntentID: approved.IntentID, AttemptID: participated,
		RequestBytes: approved.IntentBytes, RequestHash: approved.IntentHash,
		ExpiresAt: testNow().Add(time.Hour),
	})
	require.NoError(t, err)
	require.NoError(t, announcements.BeginSigning(t.Context(), participated))
	require.NoError(t, announcements.CompleteParticipation(t.Context(), approved.IntentID, participated))

	require.Equal(t, transactiondomain.StateParticipationCompleted, live.read(t, approved.IntentID).State)
	before := live.read(t, approved.IntentID)
	events := live.auditEvents(t)
	require.NoError(
		t,
		live.announcementsAt(t, func() time.Time { return testNow().Add(time.Minute) }).
			CompleteParticipation(t.Context(), approved.IntentID, participated),
	)
	require.Equal(t, before, live.read(t, approved.IntentID))
	require.Equal(t, events, live.auditEvents(t))
	found, findErr := live.service.Find(t.Context(), approved.IntentID)
	require.NoError(t, findErr)
	listed, listErr := live.service.ListAndCount(t.Context(), transactionservice.ListDTO{})
	require.NoError(t, listErr)
	repeated, repeatErr := live.service.Decide(
		t.Context(),
		transactionservice.DecideDTO{TransactionID: approved.IntentID.UUID(), Decision: "approved"},
	)
	require.NoError(t, repeatErr)
	require.Equal(t, "participation_completed", found.Item.State)
	require.Equal(t, found.Item, listed.Items[0])
	require.Equal(t, found.Item, repeated.Item)
	require.Equal(t, string(before.View.Form), found.Item.ResultForm)
	require.Empty(t, found.Item.TransactionHash)
	require.Empty(t, found.Item.ResultPayloadHash)

	replayed, replayErr := announcements.AdoptSigning(t.Context(), transactionservice.AdoptionDTO{
		IntentID:     approved.IntentID,
		AttemptID:    participated,
		RequestBytes: approved.IntentBytes,
		RequestHash:  approved.IntentHash,
		ExpiresAt:    testNow().Add(time.Hour),
	})
	require.NoError(t, replayErr)
	require.Equal(t, account.AttemptStateSucceeded, replayed.State)
	require.Equal(t, testNow(), replayed.UpdatedAt)
	require.Equal(t, testNow(), replayed.EndedAt.Val)
	require.Nil(t, replayed.ResponseBytes)
	require.False(t, replayed.ResponseHash.Valid)
	require.Equal(t, before, live.read(t, approved.IntentID))
	require.Equal(t, events, live.auditEvents(t))

	fresh := ids.AttemptID(uuid.Must(uuid.NewV7()))

	_, err = announcements.AdoptSigning(t.Context(), transactionservice.AdoptionDTO{
		IntentID: approved.IntentID, AttemptID: fresh,
		RequestBytes: approved.IntentBytes, RequestHash: approved.IntentHash,
		ExpiresAt: testNow().Add(time.Hour),
	})
	require.NoError(t, err, "the Hub's remint after a participation was refused")
	require.Equal(t, fresh, live.read(t, approved.IntentID).SigningAttemptID)
	require.Equal(t, transactiondomain.StateSigning, live.read(t, approved.IntentID).State)
	require.ErrorIs(
		t,
		announcements.CompleteParticipation(t.Context(), approved.IntentID, participated),
		transactiondomain.ErrResultSuperseded,
	)
	require.Equal(t, fresh, live.read(t, approved.IntentID).SigningAttemptID)
	require.NoError(t, announcements.BeginSigning(t.Context(), fresh))
	require.NoError(t, announcements.CompleteSigning(t.Context(), transactionservice.ResultDTO{
		IntentID:        approved.IntentID,
		AttemptID:       fresh,
		Result:          []byte("result"),
		RawTransaction:  []byte("raw"),
		TransactionHash: "0xabc",
		Form:            chain.FormTransaction,
	}))
	require.True(t, live.read(t, approved.IntentID).State.Signed())
	signedEvents := 0
	for _, event := range live.auditEvents(t) {
		if event.EventType == string(audit.EventTypeTransactionSigned) {
			signedEvents++
		}
	}
	require.Equal(t, 1, signedEvents)
}

// And the companion that keeps the widening narrow: a SUCCEEDED attempt that
// DID produce a result still refuses a replacement. That one holds the bytes a
// remint could contradict.
func TestAFreshSigningIdentifierAfterAStoredResultIsRefused(t *testing.T) {
	t.Parallel()

	live := newLiveTransactions(t, nil, testNow)
	announcements := live.announcements(t)

	approved := live.seedApproved(t, announcements)
	completed := ids.AttemptID(uuid.Must(uuid.NewV7()))

	_, err := announcements.AdoptSigning(t.Context(), transactionservice.AdoptionDTO{
		IntentID: approved.IntentID, AttemptID: completed,
		RequestBytes: approved.IntentBytes, RequestHash: approved.IntentHash,
		ExpiresAt: testNow().Add(time.Hour),
	})
	require.NoError(t, err)
	require.NoError(t, announcements.BeginSigning(t.Context(), completed))
	require.NoError(t, announcements.CompleteSigning(t.Context(), transactionservice.ResultDTO{
		IntentID: approved.IntentID, AttemptID: completed,
		Result:         []byte("the immutable result payload"),
		RawTransaction: []byte{0x02, 0xf8}, TransactionHash: "0xabc",
		Form: chain.FormTransaction,
	}))

	_, err = announcements.AdoptSigning(t.Context(), transactionservice.AdoptionDTO{
		IntentID: approved.IntentID, AttemptID: ids.AttemptID(uuid.Must(uuid.NewV7())),
		RequestBytes: approved.IntentBytes, RequestHash: approved.IntentHash,
		ExpiresAt: testNow().Add(time.Hour),
	})
	require.ErrorIs(t, err, account.ErrAttemptNotRemintable,
		"a fresh identifier replaced an attempt that had already produced the result")
	require.NotErrorIs(t, err, account.ErrAttemptStillLive,
		"an attempt that already produced the result was reported as one the Hub may retry")

	require.Equal(t, completed, live.read(t, approved.IntentID).SigningAttemptID)
}

// A row that SAYS approved without an approval this signer actually signed is
// refused, and the refusal is audited.
//
// The database narrows the signer role's INSERT so the process that talks to
// an untrusted Hub cannot write a decision bundle at all; this is the same
// forgery met at the door it would be USED through. Somebody who did reach
// these columns -- a compromised api process, a hand-run UPDATE, a bug in the
// decision path -- would otherwise have this signer compute a real signature
// under a manager approval nobody gave.
//
// Two shapes the encoding can take -- bytes that are not an artifact, and a
// well-formed approval signed by a key this signer does not hold -- and then
// one case per BINDING axis: every field boundTo compares, bent alone, carried
// by a signature that verifies. Each of those is a real approval of something
// else replayed onto this row, which is what a rewritten
// decision_artifact_bytes column would hold.
func TestAdoptingASigningAttemptRefusesAForgedApproval(t *testing.T) {
	t.Parallel()

	bend := func(mutate func(*approvalFields)) func(
		*testing.T, *liveTransactions, *transactiondomain.Transaction,
	) []byte {
		return func(
			t *testing.T, live *liveTransactions, approved *transactiondomain.Transaction,
		) []byte {
			t.Helper()

			fields := approvalFieldsFor(t, live, approved)
			mutate(&fields)

			return live.signedApproval(t, fields)
		}
	}

	for name, forge := range map[string]func(*testing.T, *liveTransactions, *transactiondomain.Transaction) []byte{
		"the artifact is not a signed container": func(
			*testing.T, *liveTransactions, *transactiondomain.Transaction,
		) []byte {
			return []byte("not an artifact at all")
		},
		"the signature is another key's": func(
			t *testing.T, _ *liveTransactions, approved *transactiondomain.Transaction,
		) []byte {
			t.Helper()

			return foreignApproval(t, approved, approved.IntentHash)
		},
		"the approval names another signer": bend(func(f *approvalFields) {
			f.signerID = uuid.Must(uuid.NewV7())
		}),
		"the approval is a rejection": bend(func(f *approvalFields) {
			f.decision = artifacts.DecisionRejected
		}),
		"the approval names another intent": bend(func(f *approvalFields) {
			f.intentID = uuid.Must(uuid.NewV7())
		}),
		"a real approval of another intent, replayed": bend(func(f *approvalFields) {
			f.intentHash = hashOfAnotherIntent
		}),
		"the approval names another account": bend(func(f *approvalFields) {
			f.accountID = uuid.Must(uuid.NewV7())
		}),
		"the approval names another key epoch": bend(func(f *approvalFields) {
			f.keyEpoch++
		}),
		"the approval names another account manifest": bend(func(f *approvalFields) {
			f.accountManifestHash = hashOfAnotherIntent
		}),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			live := newLiveTransactions(t, nil, testNow)
			announcements := live.announcements(t)

			approved := live.seedApproved(t, announcements)
			before := len(live.auditEvents(t))

			live.forgeApprovalArtifact(t, approved.IntentID, forge(t, live, approved))

			_, err := announcements.AdoptSigning(t.Context(), transactionservice.AdoptionDTO{
				IntentID: approved.IntentID, AttemptID: ids.AttemptID(uuid.Must(uuid.NewV7())),
				RequestBytes: approved.IntentBytes, RequestHash: approved.IntentHash,
				ExpiresAt: testNow().Add(time.Hour),
			})
			require.ErrorIs(t, err, errorz.TransactionNotApproved,
				"a forged approval was adopted for signing")

			after := live.read(t, approved.IntentID)
			require.Equal(t, transactiondomain.StateApproved, after.State,
				"a refused adoption moved the transaction")
			require.True(t, after.SigningAttemptID.IsZero(), "a refused adoption pointed at an attempt")

			events := live.auditEvents(t)
			require.Len(t, events, before+1, "the refusal left no trace")
			// The page is newest-first, so the refusal is its head.
			require.Equal(t, string(audit.EventTypeMismatchDetected), events[0].EventType)
		})
	}
}

// And the untouched row still adopts, so the check refuses the forgery rather
// than every approval.
func TestAdoptingASigningAttemptAcceptsThisSignersOwnApproval(t *testing.T) {
	t.Parallel()

	live := newLiveTransactions(t, nil, testNow)
	announcements := live.announcements(t)

	approved := live.seedApproved(t, announcements)

	_, err := announcements.AdoptSigning(t.Context(), transactionservice.AdoptionDTO{
		IntentID: approved.IntentID, AttemptID: ids.AttemptID(uuid.Must(uuid.NewV7())),
		RequestBytes: approved.IntentBytes, RequestHash: approved.IntentHash,
		ExpiresAt: testNow().Add(time.Hour),
	})
	require.NoError(t, err, "this signer's own approval was refused")
}

// A transaction whose window closed takes no signing attempt, even while it
// still carries the approval it was given inside the window.
func TestAdoptingASigningAttemptRefusesAnExpiredTransaction(t *testing.T) {
	t.Parallel()

	live := newLiveTransactions(t, nil, testNow)
	announcements := live.announcements(t)

	approved := live.seedApproved(t, announcements)
	live.expire(t, approved.IntentID)

	_, err := announcements.AdoptSigning(t.Context(), transactionservice.AdoptionDTO{
		IntentID: approved.IntentID, AttemptID: ids.AttemptID(uuid.Must(uuid.NewV7())),
		RequestBytes: approved.IntentBytes, RequestHash: approved.IntentHash,
		ExpiresAt: testNow().Add(time.Hour),
	})
	require.ErrorIs(t, err, errorz.TransactionStateInvalid)
}

// hashOfAnotherIntent is a well-shaped intent hash no row in these tests
// carries: a real approval over it is a real decision about a different
// transaction.
const hashOfAnotherIntent = "sha256:" +
	"00000000000000000000000000000000000000000000000000000000000000ff"

// forgeApprovalArtifact rewrites the stored decision artifact behind both
// processes' backs, which is the only way to reach the state this check
// guards: no application path writes these bytes except the decision itself.
func (l *liveTransactions) forgeApprovalArtifact(t *testing.T, intentID ids.IntentID, bytes []byte) {
	t.Helper()

	_, err := l.pool.Exec(t.Context(),
		"UPDATE transactions SET decision_artifact_bytes = $2, decision_artifact_hash = $3 WHERE intent_id = $1",
		intentID.UUID(), bytes, artifact.Hash(bytes))
	require.NoError(t, err)
}

// expire moves a stored transaction into EXPIRED with its approval intact.
func (l *liveTransactions) expire(t *testing.T, intentID ids.IntentID) {
	t.Helper()

	_, err := l.pool.Exec(t.Context(),
		"UPDATE transactions SET state = 'expired', failure_code = 'expired' WHERE intent_id = $1",
		intentID.UUID())
	require.NoError(t, err)
}

// approvalFields is every axis boundTo compares, so a case can bend exactly
// one and leave the rest honest.
type approvalFields struct {
	signerID            uuid.UUID
	accountID           uuid.UUID
	intentID            uuid.UUID
	intentHash          string
	accountManifestHash string
	keyEpoch            uint64
	decision            artifacts.Decision
}

// approvalFieldsFor is the HONEST set: an approval built from it verifies and
// binds, which is what makes a single bent field the only thing a case proves.
func approvalFieldsFor(
	t *testing.T, live *liveTransactions, approved *transactiondomain.Transaction,
) approvalFields {
	t.Helper()

	intent, err := artifacts.DecodeTransactionIntent(approved.IntentBytes)
	require.NoError(t, err)

	return approvalFields{
		signerID:            live.identity.metadata.SignerID.UUID(),
		accountID:           approved.AccountID.UUID(),
		intentID:            approved.IntentID.UUID(),
		intentHash:          approved.IntentHash,
		accountManifestHash: intent.AccountManifestHash,
		keyEpoch:            uint64(approved.KeyEpoch),
		decision:            artifacts.DecisionAccepted,
	}
}

// signedApproval produces a REAL approval by this signer's own identity over
// whatever fields it is given: the signature verifies, and only the binding
// can be made to fail.
func (l *liveTransactions) signedApproval(t *testing.T, fields approvalFields) []byte {
	t.Helper()

	approval, err := artifacts.NewTransactionApproval(
		l.identity.private, fields.signerID, fields.accountID, fields.intentID,
		fields.intentHash, fields.accountManifestHash, fields.keyEpoch,
		fields.decision, testNow().UnixMilli())
	require.NoError(t, err)

	return artifact.Signed{
		Canonical:         approval.Canonical(),
		IdentitySignature: approval.IdentitySignature,
	}.Encode()
}

// foreignApproval produces a well-formed approval of THIS transaction signed
// by a key this signer does not hold.
func foreignApproval(t *testing.T, approved *transactiondomain.Transaction, intentHash string) []byte {
	t.Helper()

	_, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	intent, err := artifacts.DecodeTransactionIntent(approved.IntentBytes)
	require.NoError(t, err)

	approval, err := artifacts.NewTransactionApproval(
		coreidentity.PrivateKey(private), uuid.Must(uuid.NewV7()), approved.AccountID.UUID(),
		approved.IntentID.UUID(), intentHash, intent.AccountManifestHash,
		uint64(approved.KeyEpoch), artifacts.DecisionAccepted, testNow().UnixMilli())
	require.NoError(t, err)

	return artifact.Signed{
		Canonical:         approval.Canonical(),
		IdentitySignature: approval.IdentitySignature,
	}.Encode()
}

func TestParticipationIsAtomicAndTerminalFailuresStayTerminal(t *testing.T) {
	t.Parallel()
	for _, outcome := range []string{"success", "parent write failure", "attempt write failure", "parent matches no row", "attempt matches no row", "failed", "expired", "native_state_lost", "historical", "response"} {
		t.Run(outcome, func(t *testing.T) {
			t.Parallel()
			live := newLiveTransactions(t, nil, testNow)
			announcements := live.announcements(t)
			approved := live.seedApproved(t, announcements)
			attemptID := ids.AttemptID(uuid.Must(uuid.NewV7()))
			_, err := announcements.AdoptSigning(t.Context(), transactionservice.AdoptionDTO{
				IntentID:     approved.IntentID,
				AttemptID:    attemptID,
				RequestBytes: approved.IntentBytes,
				RequestHash:  approved.IntentHash,
				ExpiresAt:    testNow().Add(time.Hour),
			})
			require.NoError(t, err)
			require.NoError(t, announcements.BeginSigning(t.Context(), attemptID))
			attempts := postgres.NewCeremonyAttemptRepo(live.handle)
			switch outcome {
			case "failed", "expired", "native_state_lost":
				state := account.AttemptState(outcome)
				code := account.AttemptFailureLibraryFailed
				if state == account.AttemptStateExpired {
					code = account.AttemptFailureDeadlinePassed
				}
				if state == account.AttemptStateNativeStateLost {
					code = account.AttemptFailureNativeStateLost
				}
				_, err = announcements.FailSigning(t.Context(), attemptID, state, code)
				require.NoError(t, err)
			case "historical", "response":
				err = live.manager.Do(t.Context(), func(ctx context.Context) error {
					attempt, _, readErr := attempts.GetLockByAttemptID(ctx, attemptID)
					if readErr != nil {
						return readErr
					}
					var response []byte
					hash := ""
					if outcome == "response" {
						response = []byte("result")
						hash = artifact.Hash(response)
					}
					require.NoError(t, attempt.Succeed(response, hash, testNow().Add(time.Minute)))
					_, writeErr := attempts.UpdateOutcome(ctx, attempt)

					return writeErr
				})
				require.NoError(t, err)
			case "parent write failure", "attempt write failure", "parent matches no row", "attempt matches no row":
				table := "transactions"
				if outcome == "attempt write failure" || outcome == "attempt matches no row" {
					table = "ceremony_attempts"
				}
				body := "RAISE EXCEPTION 'injected completion failure';"
				if outcome == "parent matches no row" || outcome == "attempt matches no row" {
					body = "RETURN NULL;"
				}
				_, err = live.pool.Exec(
					t.Context(),
					"CREATE FUNCTION reject_completion() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN "+body+" END $$",
				)
				require.NoError(t, err)
				_, err = live.pool.Exec(
					t.Context(),
					"CREATE TRIGGER reject_completion BEFORE UPDATE ON "+table+" FOR EACH ROW EXECUTE FUNCTION reject_completion()",
				)
				require.NoError(t, err)
			default:
				// Ordinary live success needs no injected outcome.
			}
			before := live.read(t, approved.IntentID)
			attemptBefore, _, err := attempts.GetByAttemptID(t.Context(), attemptID)
			require.NoError(t, err)
			events := live.auditEvents(t)
			err = announcements.CompleteParticipation(t.Context(), approved.IntentID, attemptID)
			if outcome != "success" && outcome != "historical" {
				require.Error(t, err)
				require.Equal(t, before, live.read(t, approved.IntentID))
				after, _, readErr := attempts.GetByAttemptID(t.Context(), attemptID)
				require.NoError(t, readErr)
				require.Equal(t, attemptBefore, after)
			} else {
				require.NoError(t, err)
				after := live.read(t, approved.IntentID)
				require.Equal(t, transactiondomain.StateParticipationCompleted, after.State)
				require.Nil(t, after.Result)
				require.False(t, after.FailureCode.Valid)
				require.Equal(t, before.View, after.View)
				ended, _, readErr := attempts.GetByAttemptID(t.Context(), attemptID)
				require.NoError(t, readErr)
				require.Equal(t, account.AttemptStateSucceeded, ended.State)
				require.Nil(t, ended.ResponseBytes)
				require.False(t, ended.ResponseHash.Valid)
				require.Equal(t, ended.EndedAt.Val, after.UpdatedAt)
				if outcome == "historical" {
					require.Equal(t, attemptBefore, ended)
				}
			}
			require.Equal(t, events, live.auditEvents(t), "participation creates no audit event")
		})
	}
}

func TestParticipationRequiresAnExistingParentAndCurrentAttempt(t *testing.T) {
	t.Parallel()
	live := newLiveTransactions(t, nil, testNow)
	announcements := live.announcements(t)
	approved := live.seedApproved(t, announcements)
	attemptID := ids.AttemptID(uuid.Must(uuid.NewV7()))
	require.ErrorIs(
		t,
		announcements.CompleteParticipation(t.Context(), ids.IntentID(uuid.Must(uuid.NewV7())), attemptID),
		transactiondomain.ErrNotFound,
	)
	require.ErrorIs(
		t,
		announcements.CompleteParticipation(t.Context(), approved.IntentID, attemptID),
		account.ErrAttemptNotFound,
	)
}

// PostgreSQL forbids these identity mismatches; this read seam also proves the
// service refuses them before writing either row if an adapter yields one.
type participationAttemptRead struct {
	transactionservice.AttemptRepository

	change func(*account.Attempt)
}

func (r participationAttemptRead) GetLockByAttemptID(
	ctx context.Context,
	attemptID ids.AttemptID,
) (*account.Attempt, bool, error) {
	value, found, err := r.AttemptRepository.GetLockByAttemptID(ctx, attemptID)
	if found {
		r.change(value)
	}

	return value, found, err
}

func TestParticipationValidatesEveryAttemptIdentityAxis(t *testing.T) {
	t.Parallel()
	changes := map[string]func(*account.Attempt){
		"account": func(a *account.Attempt) { a.AccountID = ids.AccountID(uuid.Must(uuid.NewV7())) },
		"epoch":   func(a *account.Attempt) { a.KeyEpoch++ },
		"kind":    func(a *account.Attempt) { a.Kind = account.AttemptKindDKG },
	}
	for name, change := range changes {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			live := newLiveTransactions(t, nil, testNow)
			announcements := live.announcements(t)
			approved := live.seedApproved(t, announcements)
			attemptID := ids.AttemptID(uuid.Must(uuid.NewV7()))
			_, err := announcements.AdoptSigning(t.Context(), transactionservice.AdoptionDTO{
				IntentID:     approved.IntentID,
				AttemptID:    attemptID,
				RequestBytes: approved.IntentBytes,
				RequestHash:  approved.IntentHash,
				ExpiresAt:    testNow().Add(time.Hour),
			})
			require.NoError(t, err)
			require.NoError(t, announcements.BeginSigning(t.Context(), attemptID))
			attempts := postgres.NewCeremonyAttemptRepo(live.handle)
			before, _, err := attempts.GetByAttemptID(t.Context(), attemptID)
			require.NoError(t, err)
			parentBefore := live.read(t, approved.IntentID)
			guarded := transactionservice.NewAnnouncements(transactionservice.AnnouncementsParams{
				Manager:  live.manager,
				Repo:     live.repo,
				Attempts: participationAttemptRead{AttemptRepository: attempts, change: change},
				Accounts: postgres.NewAccountRepo(live.handle),
				Chains:   viewSet,
				Identity: live.identity,
				Auditor:  live.audit,
				Now:      testNow,
			})
			require.ErrorIs(
				t,
				guarded.CompleteParticipation(t.Context(), approved.IntentID, attemptID),
				transactiondomain.ErrResultSuperseded,
			)
			after, _, err := attempts.GetByAttemptID(t.Context(), attemptID)
			require.NoError(t, err)
			require.Equal(t, before, after)
			require.Equal(t, parentBefore, live.read(t, approved.IntentID))
		})
	}
}

// The row locks serialize production callers. Exercise the repository predicate
// directly so removing its current-pointer or signing-state condition is caught.
func TestParticipationUpdateRequiresTheCurrentSigningPointer(t *testing.T) {
	t.Parallel()
	live := newLiveTransactions(t, nil, testNow)
	announcements := live.announcements(t)
	approved := live.seedApproved(t, announcements)
	attemptID := ids.AttemptID(uuid.Must(uuid.NewV7()))
	_, err := announcements.AdoptSigning(t.Context(), transactionservice.AdoptionDTO{
		IntentID:     approved.IntentID,
		AttemptID:    attemptID,
		RequestBytes: approved.IntentBytes,
		RequestHash:  approved.IntentHash,
		ExpiresAt:    testNow().Add(time.Hour),
	})
	require.NoError(t, err)
	parent := live.read(t, approved.IntentID)
	require.NoError(t, parent.MarkParticipationCompleted(testNow()))
	err = live.manager.Do(t.Context(), func(ctx context.Context) error {
		affected, updateErr := live.repo.UpdateParticipation(
			ctx,
			parent,
			ids.AttemptID(uuid.Must(uuid.NewV7())),
		)
		require.NoError(t, updateErr)
		require.Zero(t, affected)
		missing := parent.Clone()
		missing.IntentID = ids.IntentID(uuid.Must(uuid.NewV7()))
		affected, updateErr = live.repo.UpdateParticipation(ctx, missing, attemptID)
		require.NoError(t, updateErr)
		require.Zero(t, affected)
		affected, updateErr = live.repo.UpdateParticipation(ctx, parent, attemptID)
		require.NoError(t, updateErr)
		require.EqualValues(t, 1, affected)
		affected, updateErr = live.repo.UpdateParticipation(ctx, parent, attemptID)
		require.NoError(t, updateErr)
		require.Zero(t, affected)

		return nil
	})
	require.NoError(t, err)
	require.Equal(t, transactiondomain.StateParticipationCompleted, live.read(t, approved.IntentID).State)
}
