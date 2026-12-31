package announcementresponder_test

import (
	"errors"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/chain"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/testutil/waittest"
	workersannouncementresponder "github.com/vilna-io/vks-signer/internal/workers/announcementresponder"
)

// withActiveAccount is the account state a transaction decision may be
// announced under: certified and published, with the address and public key
// this signer's own DKG produced.
func withActiveAccount(self *harness, sample *fixture) {
	self.accounts.value = sample.activeAccountRow("sha256:" + zeroHex())
}

func zeroHex() string {
	out := make([]byte, 64)
	for i := range out {
		out[i] = '0'
	}

	return string(out)
}

// The first announcement of a transaction intent persists exactly what the
// Hub said and answers nothing back: nobody has decided yet.
func TestControlTransactionDecisionPersistsTheAnnouncedIntentAndAnswersNothing(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	withActiveAccount(self, sample)
	announced := self.announceIntent(t, sample.transactionRow(transactiondomain.StatePendingDecision), nil)

	frame := self.announce(t, sample.decisionControl())

	require.Nil(t, frame, "an undecided transaction was answered")
	require.NotNil(t, waittest.Within(t, announced, recordWait, "the announced intent never reached the service"))
	require.Empty(t, self.evidence.recorded)
}

// A re-announcement answers with the exact bytes the manager's approval was
// committed as.
func TestControlTransactionDecisionResendsTheStoredApprovalByteForByte(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	withActiveAccount(self, sample)

	stored := sample.transactionRow(transactiondomain.StateApproved)
	signed := artifact.Signed{Canonical: []byte("the exact approval"), IdentitySignature: []byte("the exact signature")}
	stored.Decision = &transactiondomain.StoredDecision{
		Decision: transactiondomain.DecisionApproved, Source: transactiondomain.DecisionSourceManager,
		ArtifactBytes: signed.Encode(), ArtifactHash: artifact.Hash(signed.Encode()), DecidedAt: testNow(),
	}
	self.announceIntent(t, stored, nil)

	frame := self.announce(t, sample.decisionControl())

	response := requireResponse(t, frame, pairing.ResponseTransactionApproval)
	require.Equal(t, []byte("the exact approval"), response.Artifact.Canonical)
	require.Equal(t, []byte("the exact signature"), response.Artifact.IdentitySignature)
}

// Reuse of one intent identifier with DIFFERENT canonical bytes is a
// protocol/security failure, recorded and refused.
func TestControlTransactionDecisionRefusesOneIdentifierWithDifferentBytesAndRecordsIt(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	withActiveAccount(self, sample)
	self.announceIntent(t, nil, errWrap(errorz.TransactionImmutableMismatch))

	frame := self.announce(t, sample.decisionControl())

	requireRefused(t, frame, pairing.RefusalReasonCheckFailed)
	require.Equal(t, []audit.EventType{audit.EventTypeMismatchDetected}, self.evidence.recorded)
}

// The same conflict, arriving inside a chain that carries a SECOND
// classification -- the shape a failed rollback produces: the storage adapter
// wraps errorz.StorageFailure around the very refusal that rolled the
// transaction back, so the FIRST errorz value the chain carries is Internal
// and only the deeper one is the conflict.
//
// The answer has to be the conflict's: check_failed. Leaving the control due
// would have the hub retry the same conflicting bytes forever, appending a
// mismatch to the evidence chain on every pass. The refusal branch matches
// the sentinel its own guard names, so nothing about the rest of the chain can
// outrank it.
func TestAConflictWrappedInAFailedRollbackStaysACheckFailure(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	withActiveAccount(self, sample)
	announceErr := werr.Wrapf(
		errors.Join(errorz.StorageFailure, errors.Join(errWrap(errorz.TransactionImmutableMismatch),
			werr.Wrapf(errors.New("connection reset"), "rolling back"))),
		"receiving the announced transaction",
	)
	self.announceIntent(t, nil, announceErr)

	frame := self.announce(t, sample.decisionControl())

	requireRefused(t, frame, pairing.RefusalReasonCheckFailed)
	require.Equal(t, []audit.EventType{audit.EventTypeMismatchDetected}, self.evidence.recorded)
}

// An intent whose window has already closed cannot be stored at all: the row
// would have to claim it expires before it was received. Structurally valid
// bytes, past the wall clock -- a permanent property of the announcement,
// refused check_failed about the parsed intent, never left due for the Hub to
// re-run the reaction on every reconciliation pass. Refused before the
// service is ever called.
func TestExpiredIntentIsRefusedAtReceiveAndCheckFailed(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	withActiveAccount(self, sample)

	expired := sample.intent()
	expired.ExpiresAtUnixMs = testNow().Add(-time.Second).UnixMilli()

	frame, err := self.worker.Announce(t.Context(), sample.decisionControlFor(expired), nil)

	refusal := requireRefused(t, frame, pairing.RefusalReasonCheckFailed)
	require.NoError(t, err)
	requireSubject(t, refusal, intentSubjectOf(t, sample.accountID, expired.IntentID))
	require.False(t, refusal.FromBytesAlone, "a closed window was marked the bytes' own")
	// No Announce expectation is armed: an unexpected call fails the test by
	// name — "an expired intent reached the service".
}

// Reject an EVM payload whose numeric chain differs from the wrapper's CAIP-2
// label: otherwise consent for one network could authorize a signature for
// another. Exercise the real announcement path and family validation, not the
// transaction-service fake. Persist INTENT_INVALID so redelivery does not
// repeat validation or offer the intent for approval.
func TestControlTransactionDecisionRefusesAnIntentWhoseChainIDDisagreesWithItsPayload(t *testing.T) {
	t.Parallel()

	self := newSeam(t)

	// The label names Sepolia; the payload it wraps is signed for mainnet.
	lying := self.sample.evmIntent(t, fixtureCAIP2, 1)

	frame := self.announce(t, self.sample.decisionControlFor(lying))

	refusal := requireRefused(t, frame, pairing.RefusalReasonCheckFailed)
	requireSubject(t, refusal, intentSubjectOf(t, self.sample.accountID, lying.IntentID))

	require.NotNil(t, self.store.txn, "a chain-id-lying intent left no record")
	require.Equal(t, transactiondomain.StateFailed, self.store.txn.State)
	require.Equal(t, transactiondomain.ReasonIntentInvalid, self.store.txn.FailureCode.Val)
	require.Nil(t, self.store.txn.Decision, "a refused intent carries a manager decision")
	require.Equal(t, []audit.EventType{audit.EventTypeTransactionRefused}, self.audit.appended,
		"a chain-id-lying intent recorded a reception rather than a refusal")
}

// A Bitcoin input owned by another key is permanently INTENT_INVALID.
// Persist that refusal without preventing a legitimate offer under a different
// identifier.
func TestControlTransactionDecisionRefusesForeignBitcoinInputWithTerminalFrame(t *testing.T) {
	t.Parallel()

	self := newSeam(t)
	self.bitcoinAccount(t)

	foreignIntent := self.foreignBitcoinIntent(t)

	frame, err := self.worker.Announce(
		t.Context(), self.sample.decisionControlFor(foreignIntent), nil)
	require.NoError(t, err)
	refusal := requireRefused(t, frame, pairing.RefusalReasonCheckFailed)
	requireSubject(t, refusal, intentSubjectOf(t, self.sample.accountID, foreignIntent.IntentID))

	require.NotNil(t, self.store.txn, "a foreign Bitcoin input left no record")
	require.Equal(t, transactiondomain.StateFailed, self.store.txn.State)
	require.Equal(t, transactiondomain.ReasonIntentInvalid, self.store.txn.FailureCode.Val)
	require.Equal(t, []audit.EventType{audit.EventTypeTransactionRefused}, self.audit.appended)

	// A legitimate offer for the account's own script, under its OWN
	// identifier, is not poisoned by the refused one.
	ownIntent := self.sample.intent()
	ownIntent.IntentID = uuid.MustParse("99999999-9999-4999-8999-999999999999")
	ownIntent.ChainGID = foreignIntent.ChainGID
	ownIntent.Payload = self.ownBitcoinPayload(t)
	require.NoError(t, ownIntent.Validate())
	require.Nil(t, self.announce(t, self.sample.decisionControlFor(ownIntent)))
	require.Equal(t, ids.IntentID(ownIntent.IntentID), self.store.txn.IntentID,
		"the account's own Bitcoin input was not stored")
}

// Repeated delivery of a refused intent must reuse its stored outcome.
// Count actual family calls: equal response frames alone would not prove that
// the second delivery avoided validation, writes and duplicate audit events.
func TestARefusedIntentIsJudgedOnceAndAnsweredFromTheRecord(t *testing.T) {
	t.Parallel()

	self := newSeam(t)
	self.bitcoinAccount(t)

	control := self.sample.decisionControlFor(self.foreignBitcoinIntent(t))

	first := requireRefused(t, self.announce(t, control), pairing.RefusalReasonCheckFailed)

	require.Equal(t, 1, self.calls.view, "the family was not asked at all")
	writes, appended := self.store.writes, len(self.audit.appended)

	second := requireRefused(t, self.announce(t, control), pairing.RefusalReasonCheckFailed)

	require.Equal(t, first, second, "the redelivery was answered with a different frame")
	require.Equal(t, 1, self.calls.view,
		"a redelivery had the family judge the same bytes again")
	require.Zero(t, self.calls.prepare, "a refused intent reached a signing plan")
	require.Equal(t, writes, self.store.writes, "a redelivery of a refused intent wrote to the store")
	require.Len(t, self.audit.appended, appended,
		"a redelivery of a refused intent grew the evidence chain")
	require.Nil(t, self.store.attempt, "a refused intent opened a signing attempt")
	require.Empty(t, self.evidence.recorded,
		"an intent this signer cannot act on was recorded as a security finding")
}

// A refused intent still consumes its identifier. Reusing it with different
// bytes must produce check_failed and conflict evidence, whether the new payload
// would pass or fail chain-family validation. Check reuse before invoking the
// family so an invalid replacement cannot bypass the security audit.
func TestReusingARefusedIntentIdentifierWithUnusableBytesIsStillAConflict(t *testing.T) {
	t.Parallel()

	self := newSeam(t)
	self.bitcoinAccount(t)

	foreign := self.foreignBitcoinIntent(t)
	requireRefused(t, self.announce(t, self.sample.decisionControlFor(foreign)), pairing.RefusalReasonCheckFailed)

	judged := self.calls.view

	// The same identifier over a chain this Bitcoin account may never be used
	// on. Reaching the family with it answers TransactionChainGIDUnsupported,
	// which is a describe refusal and records nothing.
	reused := self.sample.intent()
	reused.ChainGID = "tron:3448148188"
	reused.Payload = self.ownBitcoinPayload(t)
	require.Equal(t, foreign.IntentID, reused.IntentID)
	require.NoError(t, reused.Validate())

	conflict := requireRefused(t,
		self.announce(t, self.sample.decisionControlFor(reused)), pairing.RefusalReasonCheckFailed)
	requireSubject(t, conflict, intentSubjectOf(t, self.sample.accountID, reused.IntentID))
	require.False(t, conflict.FromBytesAlone, "a conflict with a stored intent was marked the bytes' own")

	require.Equal(t, []audit.EventType{audit.EventTypeMismatchDetected}, self.evidence.recorded,
		"a consumed identifier was reused without a conflict in the evidence chain")
	require.Equal(t, judged, self.calls.view,
		"the replacement bytes reached the chain family before the reuse was decided")
	require.Equal(t, foreign.Hash(), self.store.txn.IntentHash,
		"the reused identifier overwrote the refusal it was recorded under")
}

func TestReusingARefusedIntentIdentifierWithOtherBytesIsAConflict(t *testing.T) {
	t.Parallel()

	self := newSeam(t)
	self.bitcoinAccount(t)

	foreign := self.foreignBitcoinIntent(t)
	requireRefused(t, self.announce(t, self.sample.decisionControlFor(foreign)), pairing.RefusalReasonCheckFailed)

	// The same identifier, now over bytes this account could legitimately
	// sign: what changed is the announcement, not the account.
	reused := self.sample.intent()
	reused.ChainGID = foreign.ChainGID
	reused.Payload = self.ownBitcoinPayload(t)
	require.Equal(t, foreign.IntentID, reused.IntentID)
	require.NoError(t, reused.Validate())

	conflict := requireRefused(t,
		self.announce(t, self.sample.decisionControlFor(reused)), pairing.RefusalReasonCheckFailed)
	requireSubject(t, conflict, intentSubjectOf(t, self.sample.accountID, reused.IntentID))
	require.False(t, conflict.FromBytesAlone, "a conflict with a stored intent was marked the bytes' own")

	require.Equal(t, transactiondomain.StateFailed, self.store.txn.State,
		"the reused identifier overwrote the refusal it was recorded under")
	require.Equal(t, foreign.Hash(), self.store.txn.IntentHash)
	require.Equal(t, []audit.EventType{audit.EventTypeMismatchDetected}, self.evidence.recorded,
		"an identifier reused for different bytes was not recorded as a conflict")
}

// An intent naming a chain id outside the account's own network set is a
// permanent property of the announcement, and transactionservice's describe
// step is what refuses it: workers/announcementresponder maps the typed
// refusal onto a TERMINAL wire answer rather than leaving it silently due,
// where the Hub would redeliver the identical refusal forever.
func TestTransactionOutsideFormatNetworksIsRefused(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	withActiveAccount(self, sample)
	self.announceIntent(t, nil, errWrap(errorz.TransactionChainGIDUnsupported))

	frame := self.announce(t, sample.decisionControl())

	refusal := requireRefused(t, frame, pairing.RefusalReasonCheckFailed)
	require.Empty(t, self.evidence.recorded, "an ordinary describe refusal recorded a security event")

	// A terminal answer the Hub cannot act on is not a terminal answer. The
	// decision-request FRAME declares no correlation at all, so every value
	// here comes from the intent the announcement carried — and it names no
	// attempt, because a decision request has none to name.
	requireSubject(t, refusal, intentSubjectOf(t, sample.accountID, sample.intent().IntentID))
	require.False(t, refusal.FromBytesAlone, "a refusal resting on the account's networks was marked the bytes' own")
}

// The same TERMINAL mapping for the sibling describe refusal: a payload the
// chain family's own renderer rejected, or an account this signer never
// admitted.
func TestTransactionIntentRefusalIsTerminalNotLeftDue(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	withActiveAccount(self, sample)
	self.announceIntent(t, nil, errWrap(errorz.TransactionIntentRefused))

	frame := self.announce(t, sample.decisionControl())

	refusal := requireRefused(t, frame, pairing.RefusalReasonCheckFailed)
	require.Empty(t, self.evidence.recorded)

	requireSubject(t, refusal, intentSubjectOf(t, sample.accountID, sample.intent().IntentID))
	require.False(t, refusal.FromBytesAlone, "a refused intent was marked the bytes' own")
}

// Foreign inputs fail Prepare and persist INTENT_INVALID. Redelivery must
// return that terminal result without invoking native execution again.
func TestAForeignInputIsRefusedOnceAndNeverRedelivered(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	withActiveAccount(self, sample)

	approved := sample.transactionRow(transactiondomain.StateApproved)
	self.willGet(t, approved)

	minted := attemptID(t)
	pending := pendingSigningAttempt(minted, approved)
	self.adoptSigning(t, pending, nil)

	// What the real planFor wraps around a family refusal of the payload:
	// the product classification with the seam's sentinel inside it.
	signingErr := werr.Wrapf(
		errors.Join(transactiondomain.ErrIntentInvalid, chain.ErrInputForeign),
		"preparing the transaction for signing",
	)
	self.runSigning(t, workersannouncementresponder.SigningResult{}, signingErr)
	begun := self.beginSigning(t)
	failed := self.failSigning(t, true, nil)

	refusal := requireRefused(
		t, self.announce(t, sample.signingControl(minted)), pairing.RefusalReasonAttemptFailed)
	requireSubject(t, refusal, attemptSubjectOf(t, sample.accountID, minted))

	// One armed RunSigning is the pin: a second call would be unexpected, and
	// the mock refuses it by name — "the refused attempt reached the native
	// seam more than once".
	require.Equal(t, minted, waittest.Within(t, begun, recordWait, "the attempt was never begun"))
	row := waittest.Within(t, failed, recordWait, "the refusal was never recorded")
	require.Equal(t, account.AttemptStateFailed, row.state)
	require.Equal(t, account.AttemptFailureLibraryFailed, row.failure,
		"the refusal did not record the attempt terminal as work this node can never do")

	// The redelivery meets the row the first refusal wrote: the real service
	// returns the terminal attempt it already holds, and the answer comes
	// from that row -- no second native run, no second terminal transition.
	failedRow := pendingSigningAttempt(minted, approved)
	failedRow.State = account.AttemptStateFailed
	failedRow.ErrorCode = null.From(account.AttemptFailureLibraryFailed.String())
	self.willGet(t, approved)
	self.adoptSigning(t, failedRow, nil)

	self.announce(t, sample.signingControl(minted))

	// Still one armed RunSigning and one armed FailSigning: a redelivery that
	// prepared the transaction again, or recorded a second terminal
	// transition, would be an unexpected call the mock refuses by name.
}

// A decision must bind an ACTIVE account and its epoch. Refuse requests for
// accounts whose keys have not been activated by a certificate: the node takes
// no part in the intent yet, and the answer is not one the bytes earn for good.
func TestControlTransactionDecisionRefusesAnAccountThisSignerHasNotActivated(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	self.accounts.value = sample.accountRow(account.StateProvisioning)

	frame := self.announce(t, sample.decisionControl())

	requireRefused(t, frame, pairing.RefusalReasonNotParticipant)
	// No Announce expectation is armed: an unexpected call fails the test by
	// name.
}

// ---------------------------------------------------------------------------
// Signing attempts.
// ---------------------------------------------------------------------------

// The designated result party's signature reaches the wire as the immutable
// result payload, byte for byte, and never as a signed decision artifact.
func TestControlSigningAttemptCompletesAndAnswersTheResult(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	withActiveAccount(self, sample)

	approved := sample.transactionRow(transactiondomain.StateApproved)
	self.willGet(t, approved)

	attempt := attemptID(t)
	self.adoptSigning(t, pendingSigningAttempt(attempt, approved), nil)

	// The form is the sponsored one, because it is the one that would be
	// wrong by default: a worker that dropped it would hand the service an
	// empty form and the row would claim a broadcastable transaction where
	// the family built an ingredient.
	self.runSigning(t, workersannouncementresponder.SigningResult{
		Completed: true, Result: []byte("the raw result"),
		RawTransaction: []byte("0xdead"), TransactionHash: "0xhash",
		Form: chain.FormIngredient,
	}, nil)
	begun := self.beginSigning(t)
	completed := self.completeSigning(t, nil)

	frame := self.announce(t, sample.signingControl(attempt))

	response := requireResponse(t, frame, pairing.ResponseTransactionResult)
	require.Equal(t, []byte("the raw result"), response.Artifact.Canonical)
	require.Nil(t, response.Artifact.IdentitySignature, "the transaction result is not a signed decision artifact")

	require.Equal(t, attempt, waittest.Within(t, begun, recordWait, "the attempt was never begun"))
	outcome := waittest.Within(t, completed, recordWait, "the result was never recorded")
	require.Equal(t, "0xhash", outcome.TransactionHash)
	require.Equal(t, chain.FormIngredient, outcome.Form,
		"the form the execution reported did not reach the service that stores it")
}

// A participant that is not the designated result party answers nothing at
// all: it took part and has no result to publish.
func TestControlSigningAttemptRecordsParticipationWithoutAResult(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	withActiveAccount(self, sample)

	approved := sample.transactionRow(transactiondomain.StateApproved)
	self.willGet(t, approved)

	attempt := attemptID(t)
	self.adoptSigning(t, pendingSigningAttempt(attempt, approved), nil)
	self.runSigning(t, workersannouncementresponder.SigningResult{
		Completed: false,
	}, nil)
	begun := self.beginSigning(t)
	participated := self.completeParticipation(t, approved.IntentID, attempt, nil)

	frame := self.announce(t, sample.signingControl(attempt))

	require.Nil(t, frame, "a participant with no result was answered")
	require.Equal(t, attempt, waittest.Within(t, begun, recordWait, "the attempt was never begun"))
	require.Equal(t, attempt, waittest.Within(t, participated, recordWait, "the participation was never recorded"))
	// No CompleteSigning expectation is armed: an unexpected call fails the
	// test by name.
}

func TestControlSigningAttemptIgnoresSupersededParticipation(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	withActiveAccount(self, sample)

	approved := sample.transactionRow(transactiondomain.StateApproved)
	self.willGet(t, approved)

	attempt := attemptID(t)
	self.adoptSigning(t, pendingSigningAttempt(attempt, approved), nil)
	self.runSigning(t, workersannouncementresponder.SigningResult{
		Completed: false,
	}, nil)
	begun := self.beginSigning(t)
	participated := self.completeParticipation(t, approved.IntentID, attempt, transactiondomain.ErrResultSuperseded)

	frame := self.announce(t, sample.signingControl(attempt))

	require.Nil(t, frame, "a participant with no result was answered")
	require.Equal(t, attempt, waittest.Within(t, begun, recordWait, "the attempt was never begun"))
	require.Equal(t, attempt, waittest.Within(t, participated, recordWait, "the participation was never recorded"))
	// No CompleteSigning expectation is armed: an unexpected call fails the
	// test by name.
}

// A signing attempt for a transaction with no manager approval is refused:
// every signature in this delivery is authorized by an explicit decision.
func TestControlSigningAttemptRefusesATransactionWithNoApproval(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	withActiveAccount(self, sample)

	self.willGet(t, sample.transactionRow(transactiondomain.StatePendingDecision))
	self.adoptSigning(t, nil, errWrap(transactiondomain.ErrNotApproved))

	frame := self.announce(t, sample.signingControl(attemptID(t)))

	requireRefused(t, frame, pairing.RefusalReasonCheckFailed)
}

func pendingSigningAttempt(attemptID ids.AttemptID, transaction *transactiondomain.Transaction) *account.Attempt {
	return &account.Attempt{
		AttemptID: attemptID, AccountID: transaction.AccountID, KeyEpoch: transaction.KeyEpoch,
		Kind: account.AttemptKindSigning, State: account.AttemptStatePending,
		ExpiresAt: testNow().Add(30 * time.Minute), CreatedAt: testNow(), UpdatedAt: testNow(),
	}
}

// ---------------------------------------------------------------------------
// The signing refusals, one test per arm.
//
// Every one of them is a wire answer a hostile or confused Hub can provoke,
// and each says something different about what the Hub may do next. They are
// asserted apart rather than together because the SET is what a table of
// terminal answers is: an arm that quietly stops firing, or starts firing
// under another's words, is exactly what a shared test would hide.
// ---------------------------------------------------------------------------

// Reusing an attempt identifier for different work must be audited before
// returning its refusal.
func TestControlSigningAttemptRecordsAReusedAttemptIdentifierBeforeRefusingIt(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	withActiveAccount(self, sample)

	self.willGet(t, sample.transactionRow(transactiondomain.StateApproved))
	self.adoptSigning(t, nil, errWrap(account.ErrAttemptConflict))

	attempt := attemptID(t)
	frame := self.announce(t, sample.signingControl(attempt))

	refusal := requireRefused(t, frame, pairing.RefusalReasonCheckFailed)
	require.Equal(t, []audit.EventType{audit.EventTypeMismatchDetected}, self.evidence.recorded,
		"a reused signing identifier left no evidence")
	requireSubject(t, refusal, attemptSubjectOf(t, sample.accountID, attempt))
}

// A remint the Hub is not entitled to is an ordinary refusal of a legal
// question: the Hub may ask, and the answer is no. Nothing is recorded —
// filing it as identifier reuse would report the Hub for asking something it
// was allowed to ask.
func TestControlSigningAttemptRefusesARemintWithoutRecordingReuse(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	withActiveAccount(self, sample)

	self.willGet(t, sample.transactionRow(transactiondomain.StateApproved))
	self.adoptSigning(t, nil, errWrap(account.ErrAttemptNotRemintable))

	attempt := attemptID(t)
	frame := self.announce(t, sample.signingControl(attempt))

	refusal := requireRefused(t, frame, pairing.RefusalReasonCheckFailed)
	require.Empty(t, self.evidence.recorded, "a remint refusal was recorded as identifier reuse")
	requireSubject(t, refusal, attemptSubjectOf(t, sample.accountID, attempt))
}

// A previous signing attempt that has not FINISHED blocks the replacement only
// until it does, and the Hub is asked to retry rather than told the work is
// over: a refusal here would leave the transaction sitting in SIGNING until
// its own window failed it, while its peers were merely finishing the attempt
// the Hub had already moved on from.
func TestControlSigningAttemptAsksTheHubToRetryARemintBlockedByALiveAttempt(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	withActiveAccount(self, sample)

	self.willGet(t, sample.transactionRow(transactiondomain.StateApproved))
	self.adoptSigning(t, nil, errors.Join(
		errWrap(account.ErrAttemptStillLive), account.ErrAttemptNotRemintable))

	attempt := attemptID(t)
	frame := self.announce(t, sample.signingControl(attempt))

	refusal := requireStreamError(t, frame, pairing.ErrorControlOverload)
	require.Empty(t, self.evidence.recorded, "a busy signing attempt was recorded as identifier reuse")
	// No RunSigning expectation is armed: an unexpected call fails the test by
	// name — "a refused replacement started a second signing".
	require.Equal(t, attempt, refusal.AttemptID)
}

// An invalid stored approval is a security event. AdoptSigning owns its audit
// evidence; the worker maps the refusal without appending a duplicate event.
func TestControlSigningAttemptRefusesAStoredApprovalThatDoesNotVerify(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	withActiveAccount(self, sample)

	self.willGet(t, sample.transactionRow(transactiondomain.StateApproved))
	self.adoptSigning(t, nil, errWrap(transactiondomain.ErrApprovalUnverified))

	attempt := attemptID(t)
	frame := self.announce(t, sample.signingControl(attempt))

	refusal := requireRefused(t, frame, pairing.RefusalReasonCheckFailed)
	require.Empty(t, self.evidence.recorded,
		"the worker appended a second event for evidence the service already wrote")
	// No BeginSigning expectation is armed: an unexpected call fails the test
	// by name — "a refused adoption began a signing attempt".
	requireSubject(t, refusal, attemptSubjectOf(t, sample.accountID, attempt))
}

// The intent's OWN window closed while the Hub was still announcing attempts
// under it. No signature is produced under an expired intent, whatever
// deadline the announcement carries: the attempt is refused before it is
// adopted, so nothing is minted over a transaction that can no longer be sent.
func TestControlSigningAttemptRefusesAnIntentWhoseOwnWindowHasClosed(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	withActiveAccount(self, sample)

	stored := sample.transactionRow(transactiondomain.StateApproved)
	stored.ExpiresAt = testNow().Add(-time.Minute)
	self.willGet(t, stored)

	attempt := attemptID(t)
	frame := self.announce(t, sample.signingControl(attempt))

	refusal := requireRefused(t, frame, pairing.RefusalReasonAttemptFailed)
	// No AdoptSigning or RunSigning expectation is armed: an unexpected call
	// fails the test by name — "an expired intent adopted a signing attempt".
	requireSubject(t, refusal, attemptSubjectOf(t, sample.accountID, attempt))
}

// Something else recorded this attempt's end between the read and the write —
// a refusal this signer sent about it, or the shutdown. The loser of that race
// has nothing left to say: the winner already answered the Hub with the reason
// the row now holds, and a second frame would tell two stories about one
// attempt.
func TestControlSigningAttemptSaysNothingWhenAnotherPathAlreadyEndedIt(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	withActiveAccount(self, sample)

	stored := sample.transactionRow(transactiondomain.StateApproved)
	self.willGet(t, stored)

	attempt := attemptID(t)
	overdue := pendingSigningAttempt(attempt, stored)
	overdue.ExpiresAt = testNow().Add(-time.Minute)
	// Something else already moved the row terminal: THIS call recorded
	// nothing.
	self.adoptSigning(t, overdue, nil)
	failed := self.failSigning(t, false, nil)

	control := sample.signingControl(attempt)
	control.DeadlineUnixMs = testNow().Add(-time.Minute).UnixMilli()

	frame, err := self.worker.Announce(t.Context(), control, nil)

	require.NoError(t, err)
	require.Nil(t, frame, "the loser of a terminal race answered the Hub as well")
	waittest.Within(t, failed, recordWait, "the expiry was never attempted")
	// No RunSigning expectation is armed: an unexpected call fails the test
	// by name — "an expired attempt reached the signature".
}

// Re-announcing completed resultless work is answered from its terminal row.
// No execution/Begin/Complete expectation is armed: rerunning MPC fails here.
func TestControlSigningAttemptReplaysCompletedParticipationWithoutRunningMPC(t *testing.T) {
	t.Parallel()
	self := newHarness(t)
	sample := newFixture(t)
	withActiveAccount(self, sample)
	completed := sample.transactionRow(transactiondomain.StateParticipationCompleted)
	self.willGet(t, completed)
	attemptID := attemptID(t)
	attempt := pendingSigningAttempt(attemptID, completed)
	require.NoError(t, attempt.Succeed(nil, "", testNow()))
	self.adoptSigning(t, attempt, nil)
	frame := self.announce(t, sample.signingControl(attemptID))
	require.Nil(t, frame)
}

// ---------------------------------------------------------------------------
// The signer list and the account state a signing attempt needs.
// ---------------------------------------------------------------------------

// A signing quorum that is not strictly ascending by signer id bytes is
// refused check_failed before the transaction is read: its first member is
// the result party, and the node never sorts the hub's list itself.
func TestASigningQuorumNotAscendingIsCheckFailed(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	withActiveAccount(self, sample)

	attempt := attemptID(t)
	control := sample.signingControl(attempt)
	control.QuorumSignerIDs = []ids.SignerID{sample.roster[1], sample.roster[0]}

	refusal := requireRefused(t, self.announce(t, control), pairing.RefusalReasonCheckFailed)
	requireSubject(t, refusal, attemptSubjectOf(t, sample.accountID, attempt))
	require.False(t, refusal.FromBytesAlone, "a refusal of the quorum's order is remembered")
	// No Get, AdoptSigning or RunSigning expectation is armed: an unexpected
	// call fails the test by name.
}

// willFindNoTransaction arms one Transactions.Get call that finds nothing.
func (h *harness) willFindNoTransaction(t *testing.T) {
	t.Helper()

	h.transactions.EXPECT().Get(mock.Anything, mock.Anything).Return(nil, false, nil).Once()
}

// A signing attempt whose intent is at a key epoch above the node's active
// one needs an account state the node does not hold yet.
func TestASigningIntentAboveTheActiveEpochIsNotYetBehind(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	withActiveAccount(self, sample)
	self.willFindNoTransaction(t)

	intent := sample.intent()
	intent.KeyEpoch = 1

	attempt := attemptID(t)
	control := sample.signingControl(attempt)
	control.Canonical = intent.Canonical()

	answer := requireNotYet(t, self.announce(t, control), pairing.NotYetReasonAccountStateBehind)
	requireSubject(t, answer, attemptSubjectOf(t, sample.accountID, attempt))
}

// A signing attempt whose intent is at a key epoch below the node's active
// one needs the share of an earlier state, which the node does not hold.
func TestASigningIntentBelowTheActiveEpochIsNoShare(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	withActiveAccount(self, sample)
	self.accounts.value.KeyEpoch = 2
	self.willFindNoTransaction(t)

	attempt := attemptID(t)
	refusal := requireRefused(t, self.announce(t, sample.signingControl(attempt)), pairing.RefusalReasonNoShare)
	requireSubject(t, refusal, attemptSubjectOf(t, sample.accountID, attempt))
}

// A signing attempt for an account this signer never admitted is refused
// not_participant; one for an intent this signer holds no decision on, at
// the state it holds, is a signature its managers never approved.
func TestASigningAttemptWithoutTheAccountOrTheIntentIsRefused(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	self.willFindNoTransaction(t)

	attempt := attemptID(t)
	refusal := requireRefused(t, self.announce(t, sample.signingControl(attempt)), pairing.RefusalReasonNotParticipant)
	requireSubject(t, refusal, attemptSubjectOf(t, sample.accountID, attempt))

	self = newHarness(t)
	withActiveAccount(self, sample)
	self.willFindNoTransaction(t)

	attempt = attemptID(t)
	refusal = requireRefused(t, self.announce(t, sample.signingControl(attempt)), pairing.RefusalReasonCheckFailed)
	requireSubject(t, refusal, attemptSubjectOf(t, sample.accountID, attempt))
}
