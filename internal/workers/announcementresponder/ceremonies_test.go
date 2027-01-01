package announcementresponder_test

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/audit"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
	"github.com/vilna-io/vks-signer/internal/testutil/waittest"
	workersannouncementresponder "github.com/vilna-io/vks-signer/internal/workers/announcementresponder"
)

// withAcceptedVault seeds the accepted-vault lookup an account manifest is
// checked against, at the hash the fixture's own manifest carries.
func withAcceptedVault(self *harness, sample *fixture) {
	self.acceptedVaults.byHash = map[string]*vault.Vault{
		sample.vaultManifest.Hash(): sample.vaultRow(vault.StateAccepted),
	}
}

// An account manifest at key epoch zero whose bytes do not decode is refused
// check_failed under the attempt the frame names, as a change refuses the
// same bytes, and the node reports no error of its own.
func TestAKeyGenerationManifestThatDoesNotDecodeIsCheckFailed(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	attempt := attemptID(t)
	control := sample.accountManifestControl(attempt)
	control.Canonical = []byte("not a manifest")

	frame, err := self.worker.Announce(t.Context(), control, nil)
	require.NoError(t, err, "bytes the hub sent were reported as a failure of the node")

	refusal := requireRefused(t, frame, pairing.RefusalReasonCheckFailed)
	requireSubject(t, refusal, attemptSubjectOf(t, sample.accountID, attempt))
}

// The attempt handed to execution runs under THIS account's own axes -- its
// id, its key epoch, the DKG kind -- never under anything else the frame
// happened to carry beside the manifest.
func TestDKGRunsUnderTheAccountBinding(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	withAcceptedVault(self, sample)

	attempt := attemptID(t)
	self.accounts.value = sample.accountRow(account.StateProvisioning)
	self.admissions.attempt = sample.attemptRow(attempt, account.AttemptKindDKG, account.AttemptStatePending)

	dkgResult := workersannouncementresponder.DKGResult{Attestation: sample.keyAttestation(t, attempt)}
	dkgRequests := self.runDKG(t, dkgResult, nil)
	begin := self.begin(t)
	succeeded := sample.attemptRow(attempt, account.AttemptKindDKG, account.AttemptStateSucceeded)
	succeeded.ResponseBytes = artifact.SignedResponse(dkgResult.Attestation).Encode()
	self.succeed(t, succeeded)

	self.announce(t, sample.accountManifestControl(attempt))

	request := waittest.Within(t, dkgRequests, recordWait, "the execution seam was not asked to run the DKG")
	require.Equal(t, sample.accountID, request.Attempt.AccountID.UUID())
	require.Equal(t, int64(0), request.Attempt.KeyEpoch)
	require.Equal(t, account.AttemptKindDKG, request.Attempt.Kind)
	require.Equal(t, sample.accountM.Canonical(), request.Manifest.Canonical(),
		"the manifest handed to execution is not the one this signer admitted")

	require.Len(t, self.admissions.started, 1)
	require.Equal(t, sample.accountID, self.admissions.started[0].AccountID.UUID())
	require.Len(t, self.admissions.adopted, 1)
	require.Equal(t, account.AttemptKindDKG, self.admissions.adopted[0].Kind)
	require.Equal(t, attempt, self.admissions.adopted[0].AttemptID)
	require.Equal(t, int64(0), self.admissions.adopted[0].KeyEpoch)

	require.Equal(t, attempt, waittest.Within(t, begin, recordWait, "the attempt was never begun"))
}

// The whole key generation round trip: admission, adoption, execution, and
// the wire answer carrying the exact bytes the attempt committed, in the key
// attestation frame.
func TestControlAccountManifestAdmitsAndAnswersTheKeyAttestation(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	withAcceptedVault(self, sample)

	attempt := attemptID(t)
	self.accounts.value = sample.accountRow(account.StateProvisioning)
	self.admissions.attempt = sample.attemptRow(attempt, account.AttemptKindDKG, account.AttemptStatePending)

	attestation := sample.keyAttestation(t, attempt)
	dkgResult := workersannouncementresponder.DKGResult{Attestation: attestation}
	self.runDKG(t, dkgResult, nil)
	begin := self.begin(t)
	succeeded := sample.attemptRow(attempt, account.AttemptKindDKG, account.AttemptStateSucceeded)
	succeeded.ResponseBytes = artifact.SignedResponse(attestation).Encode()
	succeededRow := self.succeed(t, succeeded)

	frame := self.announce(t, sample.accountManifestControl(attempt))

	response := requireResponse(t, frame, pairing.ResponseKeyAttestation)
	require.Equal(t, attestation.Canonical, response.Artifact.Canonical)
	require.Equal(t, attestation.IdentitySignature, response.Artifact.IdentitySignature)

	require.Equal(t, attempt, waittest.Within(t, begin, recordWait, "the attempt was never begun"))
	outcome := waittest.Within(t, succeededRow, recordWait, "the outcome was never committed")
	require.Equal(t, audit.EventTypeKeyAttestationEmitted, outcome.AuditEvent)
	require.Equal(t, artifact.SignedResponse(attestation), outcome.Response,
		"the outcome records another response than the one answered")
	require.Equal(t, account.EpochStateAttested, outcome.EpochState)
}

// A re-announcement of a succeeded attempt resends the exact stored response
// and runs nothing: no Begin, no execution call.
func TestControlAccountManifestResendsAStoredAttestationWithoutRunningAnything(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	withAcceptedVault(self, sample)

	self.accounts.value = sample.accountRow(account.StateProvisioning)

	succeeded, attestation := sample.keyAttemptRow(t)
	self.admissions.attempt = succeeded

	frame := self.announce(t, sample.accountManifestControl(succeeded.AttemptID))

	answer := requireResponse(t, frame, pairing.ResponseKeyAttestation)
	require.Equal(t, attestation.Canonical, answer.Artifact.Canonical)
	require.Equal(t, attestation.IdentitySignature, answer.Artifact.IdentitySignature)

	// No Begin and no RunDKG expectation is armed: an unexpected call fails
	// the test by name, which is how the mocks spell "a resend ran the
	// ceremony again".
}

// A stored key generation answer that is not a key attestation is this
// signer's own storage fault, not a stale attempt: the repeat is reported as
// a storage failure, so it stays visible and due, and the Hub is told
// nothing it could read as a verdict on the attempt. The error is returned,
// never raised: the session and the process go on.
func TestARepeatWhoseStoredAnswerIsNotAKeyAttestationIsAStorageFault(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	withAcceptedVault(self, sample)

	self.accounts.value = sample.accountRow(account.StateProvisioning)

	succeeded, _ := sample.keyAttemptRow(t)
	succeeded.ResponseBytes = artifact.Response{
		Canonical: []byte("no key attestation"), IdentitySignature: []byte("signature"),
	}.Encode()
	self.admissions.attempt = succeeded

	frame, err := self.worker.Announce(t.Context(), sample.accountManifestControl(succeeded.AttemptID), nil)
	require.ErrorIs(t, err, errorz.StorageFailure)
	require.Nil(t, frame, "a corrupted stored answer was answered to the Hub")

	// No Begin, RunDKG, Succeed, Fail or evidence expectation is armed.
}

// An attempt this process is not running any more -- a restart destroyed it
// -- is refused attempt_failed: a new run is needed.
func TestControlAccountManifestAnswersAttemptFailedForARestartedAttempt(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	withAcceptedVault(self, sample)

	attempt := attemptID(t)
	self.accounts.value = sample.accountRow(account.StateProvisioning)
	self.admissions.attempt = sample.attemptRow(attempt, account.AttemptKindDKG, account.AttemptStateNativeStateLost)

	frame := self.announce(t, sample.accountManifestControl(attempt))

	requireRefused(t, frame, pairing.RefusalReasonAttemptFailed)
}

// An attempt whose own deadline has passed is expired HERE, locally, on the
// control lane's own re-announcement -- the case a CeremonyAbort would not
// even reach, because the Hub stops announcing the abort itself once the
// closed attempt's own deadline is the one that has passed.
func TestControlAccountManifestExpiresAnAttemptWhoseDeadlineHasPassed(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	withAcceptedVault(self, sample)

	attempt := attemptID(t)
	self.accounts.value = sample.accountRow(account.StateProvisioning)

	pending := sample.attemptRow(attempt, account.AttemptKindDKG, account.AttemptStatePending)
	pending.ExpiresAt = testNow().Add(-time.Minute)
	self.admissions.attempt = pending
	failed := self.fail(t, true, nil)

	control := sample.accountManifestControl(attempt)
	control.DeadlineUnixMs = testNow().Add(-time.Minute).UnixMilli()

	frame := self.announce(t, control)

	requireRefused(t, frame, pairing.RefusalReasonAttemptFailed)
	row := waittest.Within(t, failed, recordWait, "the expiry was never recorded")
	require.Equal(t, account.AttemptStateExpired, row.state)
	require.Equal(t, account.AttemptFailureDeadlinePassed, row.failure)
}

// An in-memory renewal must prevent stale stored timing from expiring a live
// attempt and admitting a replacement over the same account epoch.
func TestALiveRunsRowIsNotExpiredByAReAnnouncementAndNoReplacementIsAdmitted(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	withAcceptedVault(self, sample)

	original := attemptID(t)
	self.accounts.value = sample.accountRow(account.StateProvisioning)

	// The row's own stale term, exactly as the sibling test above: adopted
	// short, and never moved by the in-memory-only lease extension a live
	// reconnect would have earned it.
	live := sample.attemptRow(original, account.AttemptKindDKG, account.AttemptStateRunning)
	live.ExpiresAt = testNow().Add(-time.Minute)
	self.admissions.attempt = live
	self.admissions.blockedBy = live

	// Permit registration while testing in-memory lease authority.
	self.ceremonies.EXPECT().Attempt(mock.Anything, mock.Anything).Return(nil, false, nil).Maybe()

	// Standing in for the native round still executing between Open and
	// Release: registered in the SAME process-owned relay Worker.Announce
	// reads through settleLive's own new check. Nothing about the round
	// itself needs to run — Relay.Open's own registration is the fact under
	// test, exactly as relay_live_test.go's shutdown proofs use it.
	_, err := self.relay.Open(t.Context(), mpc.AttemptBinding{
		AttemptID:           original,
		AccountID:           ids.AccountID(sample.accountID),
		AccountManifestHash: sample.accountM.Hash(),
		KeyEpoch:            0,
		Suite:               sample.suite,
		Kind:                account.AttemptKindDKG,
		ExpiresAtUnixMs:     testNow().Add(time.Hour).UnixMilli(), // the registry's OWN, extended lease
	}, pairing.Roster{}, sample.roster[0])
	require.NoError(t, err, "the fixture's own registration must succeed")

	// A restamped announcement may still carry the row's stale deadline.
	// The live registry must keep the attempt running and reject duplicate
	// registration at Relay.Open rather than starting the same attempt twice.
	begin := self.begin(t)
	requests := self.runDKG(t, workersannouncementresponder.DKGResult{}, workersannouncementresponder.ErrJobBusy)

	control := sample.accountManifestControl(original)
	control.DeadlineUnixMs = testNow().Add(-time.Minute).UnixMilli()

	// No Fail expectation is armed: an unexpected call fails the test by
	// name, which is how the mock spells "the live run's row was expired
	// out from under it" -- the defect this fix closes.
	_, announceErr := self.worker.Announce(t.Context(), control, nil)
	require.ErrorIs(t, announceErr, workersannouncementresponder.ErrJobBusy,
		"the re-announcement reached the native call instead of settling as still running")

	waittest.Within(t, begin, recordWait, "the re-announcement never re-ran Begin")
	waittest.Within(t, requests, recordWait, "the re-announcement never reached RunDKG")

	// The registry still holds the ORIGINAL attempt: nothing in this test,
	// including the fix, ever released it.
	_, stillLive := self.relay.DeadlineUnixMsForTest(original)
	require.True(t, stillLive, "the original run's own registration was lost")

	// The row the remint guard would read is exactly as adopted: Running,
	// no ErrorCode. Remintable() is false for a non-terminal row by
	// construction (its own doc: "a live attempt is not remintable
	// either"), which is the fact this whole fix protects.
	require.Equal(t, account.AttemptStateRunning, live.State,
		"the live run's row was moved terminal by a re-announcement")
	require.False(t, live.Remintable(), "a running attempt's own row reported itself remintable")

	// The Hub's own reaction to what this call actually told it (nothing,
	// via ErrJobBusy left due) would be to keep waiting, not to mint a
	// replacement -- but drive the guard directly, the same way the app
	// layer would for a replacement the Hub sent anyway. account.ErrAttemptStillLive
	// is a REFUSAL FRAME (CONTROL_OVERLOAD, retryable), not a Go error --
	// refuseStart answers it on the wire rather than returning it
	// (ceremonies.go) -- so what this call must NOT do is register a second
	// native run, which the registry check below is the actual proof of.
	replacement := attemptID(t)
	replacementControl := sample.accountManifestControl(replacement)

	replacementFrame, replacementErr := self.worker.Announce(t.Context(), replacementControl, nil)
	require.NoError(t, replacementErr)
	requireStreamError(t, replacementFrame, pairing.ErrorControlOverload)

	_, replacementRegistered := self.relay.DeadlineUnixMsForTest(replacement)
	require.False(t, replacementRegistered,
		"a second native run registered for the same account epoch — two runs on one epoch")
}

// Probe inside Succeed: native work has finished but its result is not committed,
// so the registration must still refuse a competing run.
func TestAReAnnouncementLandingBetweenRunDKGsReturnAndItsCommitStaysRefused(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	withAcceptedVault(self, sample)

	attempt := attemptID(t)
	self.accounts.value = sample.accountRow(account.StateProvisioning)
	self.admissions.attempt = sample.attemptRow(attempt, account.AttemptKindDKG, account.AttemptStatePending)

	binding := mpc.AttemptBinding{
		AttemptID:           attempt,
		AccountID:           ids.AccountID(sample.accountID),
		AccountManifestHash: sample.accountM.Hash(),
		KeyEpoch:            0,
		Suite:               sample.suite,
		Kind:                account.AttemptKindDKG,
		ExpiresAtUnixMs:     testNow().Add(time.Hour).UnixMilli(),
	}

	// Permit fresh-row checks; this case isolates the occupied registry slot.
	self.ceremonies.EXPECT().Attempt(mock.Anything, mock.Anything).Return(nil, false, nil).Maybe()

	// Standing in for the real Open call mpcattempt.Execution.RunDKG makes
	// before it ever reaches CreateShare -- the fixture opens it directly
	// (relay_live_test.go's own pattern) because the execution seam below is
	// a double, and what this test is about is the registry's own window,
	// not the computation.
	opened, err := self.relay.Open(t.Context(), binding, pairing.Roster{}, sample.roster[0])
	require.NoError(t, err, "the fixture's own registration must succeed")

	dkgResult := workersannouncementresponder.DKGResult{Attestation: sample.keyAttestation(t, attempt)}
	// The release RunDKG would have handed back to runDKGAttempt: this
	// fixture's own Open, not a no-op, so the probe below is asking the
	// SAME registry entry the product's own call would be holding open.
	self.runDKGWithRelease(t, dkgResult, opened.Release, nil)
	begin := self.begin(t)

	succeeded := sample.attemptRow(attempt, account.AttemptKindDKG, account.AttemptStateSucceeded)
	succeeded.ResponseBytes = artifact.SignedResponse(dkgResult.Attestation).Encode()

	var probeErr error

	committed := make(chan workersannouncementresponder.Outcome, 1)
	self.ceremonies.EXPECT().Succeed(mock.Anything, mock.Anything).
		Run(func(_ context.Context, outcome workersannouncementresponder.Outcome) {
			// The window itself: RunDKG has returned (this call is what
			// runDKGAttempt makes AFTER it did), and the commit has not
			// happened yet (this call has not returned). A re-announcement
			// arriving right here is Defect B's own reproduction.
			_, probeErr = self.relay.Open(t.Context(), binding, pairing.Roster{}, sample.roster[0])
			committed <- outcome
		}).
		Return(succeeded, nil).Once()

	self.announce(t, sample.accountManifestControl(attempt))

	waittest.Within(t, begin, recordWait, "the attempt was never begun")
	waittest.Within(t, committed, recordWait, "the key generation outcome was never committed")

	require.ErrorIs(t, probeErr, workersannouncementresponder.ErrJobBusy,
		"a re-announcement landing between the finished computation and its commit opened a second native run")

	// Outcome handling must eventually release the slot.
	_, err = self.relay.Open(t.Context(), binding, pairing.Roster{}, sample.roster[0])
	require.NoError(t, err, "the registry slot stayed busy after its commit, not merely through it")
}

// An announcement can read before another run commits but reach Open afterward.
// The empty registry alone cannot reject it; the fresh persisted-state check must.
// Drive this order synchronously by changing the row state between Open calls.
func TestAReAnnouncementWhoseReadPredatesItsSiblingsCommitIsRefusedWhenItReachesOpen(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	withAcceptedVault(self, sample)

	attempt := attemptID(t)
	self.accounts.value = sample.accountRow(account.StateProvisioning)
	self.admissions.attempt = sample.attemptRow(attempt, account.AttemptKindDKG, account.AttemptStatePending)

	binding := mpc.AttemptBinding{
		AttemptID:           attempt,
		AccountID:           ids.AccountID(sample.accountID),
		AccountManifestHash: sample.accountM.Hash(),
		KeyEpoch:            0,
		Suite:               sample.suite,
		Kind:                account.AttemptKindDKG,
		ExpiresAtUnixMs:     testNow().Add(time.Hour).UnixMilli(),
	}

	dkgResult := workersannouncementresponder.DKGResult{Attestation: sample.keyAttestation(t, attempt)}

	running := sample.attemptRow(attempt, account.AttemptKindDKG, account.AttemptStateRunning)
	succeeded := sample.attemptRow(attempt, account.AttemptKindDKG, account.AttemptStateSucceeded)
	succeeded.ResponseBytes = artifact.SignedResponse(dkgResult.Attestation).Encode()

	// settled reports the row Relay.Open's own fresh read would find, at
	// whichever instant this test has reached: RUNNING until the winner's
	// commit "lands" below, SUCCEEDED afterwards. This stands in for the one
	// database row two real reactions would both be reading -- one process,
	// one registry, one row, exactly as production has it -- without needing
	// two goroutines to race it: Open's own decision depends only on what
	// THIS read returns, never on when its caller decided to ask.
	var settled atomic.Bool

	self.ceremonies.EXPECT().Attempt(mock.Anything, mock.Anything).
		RunAndReturn(func(context.Context, ids.AttemptID) (*account.Attempt, bool, error) {
			if settled.Load() {
				return succeeded, true, nil
			}

			return running, true, nil
		}).Maybe()

	// The winner: reads a RUNNING row, same as every real reaction's own
	// settleLive would at this instant, and registers normally -- an honest
	// first Open, exactly what relay_test.go's own
	// TestAFreshPendingOrRunningRowStillOpensNormally proves in isolation.
	winner, err := self.relay.Open(t.Context(), binding, pairing.Roster{}, sample.roster[0])
	require.NoError(t, err, "the winner's own registration must succeed")

	// Simulate a completed commit and released slot before the stale caller opens.
	winner.Release()
	settled.Store(true)

	// The loser: this is the reaction that read the row back when settled was
	// still false -- settleLive's own run=true, taken at admission, long
	// before this call -- and only now, after its sibling's commit and
	// release, reaches Open. Nothing about THIS call's own arguments differs
	// from the winner's; the only thing that moved is the row a fresh read
	// finds.
	opened, probeErr := self.relay.Open(t.Context(), binding, pairing.Roster{}, sample.roster[0])

	require.ErrorIs(
		t,
		probeErr,
		workersannouncementresponder.ErrAttemptRowSettled,
		"a re-announcement whose own read predates its sibling's commit opened a second native run once it reached Open",
	)
	require.Nil(t, opened.Transport, "a refused Open still handed back a transport")
	require.Nil(t, opened.Release, "a refused Open still handed back a registry reservation to free")

	// A refused Open must not leave a reservation behind.
	settled.Store(false)

	_, err = self.relay.Open(t.Context(), binding, pairing.Roster{}, sample.roster[0])
	require.NoError(t, err, "the refused re-announcement left the registry slot busy")
}

// Shutdown must sweep an attempt even while its finished result is committing.
func TestShutdownSweepsAnAttemptWhoseCommitIsStillInFlight(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	withAcceptedVault(self, sample)

	attempt := attemptID(t)
	self.accounts.value = sample.accountRow(account.StateProvisioning)
	self.admissions.attempt = sample.attemptRow(attempt, account.AttemptKindDKG, account.AttemptStatePending)

	binding := mpc.AttemptBinding{
		AttemptID:           attempt,
		AccountID:           ids.AccountID(sample.accountID),
		AccountManifestHash: sample.accountM.Hash(),
		KeyEpoch:            0,
		Suite:               sample.suite,
		Kind:                account.AttemptKindDKG,
		ExpiresAtUnixMs:     testNow().Add(time.Hour).UnixMilli(),
	}

	// Permit admission; this case exercises shutdown during the commit window.
	self.ceremonies.EXPECT().Attempt(mock.Anything, mock.Anything).Return(nil, false, nil).Maybe()

	opened, err := self.relay.Open(t.Context(), binding, pairing.Roster{}, sample.roster[0])
	require.NoError(t, err, "the fixture's own registration must succeed")

	dkgResult := workersannouncementresponder.DKGResult{Attestation: sample.keyAttestation(t, attempt)}
	self.runDKGWithRelease(t, dkgResult, opened.Release, nil)
	begin := self.begin(t)

	succeeded := sample.attemptRow(attempt, account.AttemptKindDKG, account.AttemptStateSucceeded)
	succeeded.ResponseBytes = artifact.SignedResponse(dkgResult.Attestation).Encode()

	var aborted []*workersannouncementresponder.AbortedAttempt

	committed := make(chan workersannouncementresponder.Outcome, 1)
	self.ceremonies.EXPECT().Succeed(mock.Anything, mock.Anything).
		Run(func(_ context.Context, outcome workersannouncementresponder.Outcome) {
			// Native work is finished while the outcome write is still in flight.
			aborted = self.relay.AbortNativeAttempts()
			committed <- outcome
		}).
		Return(succeeded, nil).Once()

	require.NotPanics(t, func() {
		self.announce(t, sample.accountManifestControl(attempt))
	}, "the release a finished write still holds must not panic on a slot shutdown already swept")

	waittest.Within(t, begin, recordWait, "the attempt was never begun")
	waittest.Within(t, committed, recordWait, "the key generation outcome was never committed")

	require.Len(t, aborted, 1,
		"shutdown found nothing to sweep -- the registry slot had already been freed before the commit")
	require.Equal(t, attempt, aborted[0].AttemptID)
	require.Equal(t, account.AttemptKindDKG, aborted[0].Kind)

	// The slot does not stay busy either: freed by the sweep already, and
	// runDKGAttempt's own later release (the same closure, called again) is
	// a safe no-op over it -- proven above by require.NotPanics, and here by
	// Open succeeding rather than repeating ErrJobBusy.
	_, err = self.relay.Open(t.Context(), binding, pairing.Roster{}, sample.roster[0])
	require.NoError(t, err, "the swept slot stayed busy after shutdown")
}

// A Hub that reuses one attempt identifier for different immutable input is
// contradicting itself: the conflict is recorded in the append-only chain and
// refused, never treated as a benign duplicate.
func TestControlAccountManifestRefusesAReusedAttemptIdentifier(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	withAcceptedVault(self, sample)

	attempt := attemptID(t)
	self.accounts.value = sample.accountRow(account.StateProvisioning)
	self.admissions.startErr = werr.Wrapf(
		errors.Join(errorz.AccountAttemptConflict, account.ErrAttemptConflict),
		"reused",
	)

	frame := self.announce(t, sample.accountManifestControl(attempt))

	requireRefused(t, frame, pairing.RefusalReasonCheckFailed)
	require.Equal(t, []audit.EventType{audit.EventTypeMismatchDetected}, self.evidence.recorded)
}

// accountservice.Admit's own refusals -- a vault not yet accepted, an
// unsupported suite, the manager's ceiling -- are answered on the wire and
// are never security events: nothing about them names a Hub contradicting
// itself, only an account this signer will not admit.
func TestControlAccountManifestRefusesAdmissionWithoutRecordingEvidence(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	withAcceptedVault(self, sample)

	self.admissions.startErr = errorz.AccountSuiteUnsupported

	attempt := attemptID(t)
	frame := self.announce(t, sample.accountManifestControl(attempt))

	requireRefused(t, frame, pairing.RefusalReasonCheckFailed)
	require.Empty(t, self.evidence.recorded, "an ordinary admission refusal recorded a security event")
}

// The AccountManifest frame is the one control class the contract gives an
// account id and a key epoch of its own, beside the canonical manifest, and
// nothing on the wire keeps them in step. A frame naming ANOTHER account than
// the manifest it carries is internally contradictory: unchecked, it would
// admit and run the manifest's account while every refusal about that work
// named the frame's. Nothing is admitted, nothing is adopted, and no MPC frame
// is produced.
func TestAnAccountManifestAnnouncedUnderAnotherAccountIsRefusedBeforeAdmission(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	withAcceptedVault(self, sample)

	attempt := attemptID(t)
	stranger := ids.AccountID(uuid.MustParse("5eaf00d0-0000-4000-8000-000000000001"))
	control := sample.accountManifestControl(attempt)
	control.AccountID = stranger

	frame := self.announce(t, control)

	refusal := requireRefused(t, frame, pairing.RefusalReasonCheckFailed)

	// The FRAME's own account and attempt, because they are the Hub's
	// correlation for the announcement it has to terminate; the hash of the
	// bytes that arrived, because neither side disputes it; and no epoch at
	// all, because the two disagree about it.
	requireSubject(t, refusal, attemptSubjectOf(t, stranger.UUID(), attempt))

	require.Empty(t, self.admissions.started, "a contradictory announcement reached admission")
	require.Empty(t, self.admissions.adopted, "a contradictory announcement adopted an attempt")
	// No RunDKG expectation is armed: an unexpected call fails the test by
	// name — "a contradictory announcement started the key generation".
	require.Empty(t, self.evidence.recorded, "a contradictory announcement recorded a security event")
}

// The same for the other axis the frame carries. Epoch zero is the real epoch
// of every initial key generation, so the hostile value is a LATER one: a
// frame claiming epoch 7 over a manifest for epoch 0 would run the ceremony
// under 0 and correlate it under 7. A frame above key epoch zero is judged
// as a change, whose first rule refuses a frame whose key epoch is not its
// manifest's (transfer.ReasonFrameMismatch); it never reaches the admission
// of a key generation.
func TestAnAccountManifestAnnouncedUnderAnotherKeyEpochIsRefusedBeforeAdmission(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	withAcceptedVault(self, sample)
	self.transfers.admitted = transfer.Admitted{
		Decision: transfer.ChangeDecision{Outcome: transfer.OutcomeRefused, Reason: transfer.ReasonFrameMismatch},
	}

	attempt := attemptID(t)
	control := sample.accountManifestControl(attempt)
	control.KeyEpoch = 7

	frame := self.announce(t, control)

	refusal := requireRefused(t, frame, pairing.RefusalReasonCheckFailed)

	// Neither 0 nor 7: the refusal says it knows no epoch for an announcement
	// whose two halves name different ones.
	requireSubject(t, refusal, attemptSubjectOf(t, sample.accountID, attempt))

	require.Empty(t, self.admissions.started, "a contradictory announcement reached admission")
	require.Empty(t, self.admissions.adopted, "a contradictory announcement adopted an attempt")
	// No RunDKG expectation is armed: an unexpected call fails the test by
	// name — "a contradictory announcement started the key generation".
	require.Empty(t, self.evidence.recorded, "a contradictory announcement recorded a security event")
}

// ---------------------------------------------------------------------------
// Activation self-test.
// ---------------------------------------------------------------------------

// The full activation round trip: the challenge validated against the
// account's own suite and axes, the self-test run, and the quorum signature
// carried on the wire response.
func TestControlActivationRequestRunsSelfTestAndAnswers(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)

	attempt := attemptID(t)
	self.accounts.value = sample.accountRow(account.StateProvisioning)
	self.epochOf(t, sample.attestedEpochRow())
	self.adopt(t, sample.attemptRow(attempt, account.AttemptKindActivation, account.AttemptStatePending), nil)

	activationResult := workersannouncementresponder.ActivationResult{
		Attestation: artifact.Signed{
			Canonical: []byte("activation attestation"), IdentitySignature: []byte("sig"),
		},
		QuorumSignature: []byte("quorum sig"),
	}
	activationReqs := self.runActivation(t, activationResult, nil)
	begin := self.begin(t)
	succeeded := sample.attemptRow(attempt, account.AttemptKindActivation, account.AttemptStateSucceeded)
	succeeded.ResponseBytes = artifact.Response{
		Canonical: []byte("activation attestation"), IdentitySignature: []byte("sig"),
		QuorumSignature: []byte("quorum sig"),
	}.Encode()
	committedRow := self.succeed(t, succeeded)

	frame := self.announce(t, sample.activationControl(attempt))

	response := requireResponse(t, frame, pairing.ResponseActivationAttestation)
	require.Equal(t, []byte("activation attestation"), response.Artifact.Canonical)
	require.Equal(t, []byte("quorum sig"), response.QuorumSignature)

	request := waittest.Within(t, activationReqs, recordWait, "the self-test was never adopted")
	require.Equal(t, sample.accountID, request.Attempt.AccountID.UUID())
	require.Equal(t, attempt, waittest.Within(t, begin, recordWait, "the attempt was never begun"))
	committed := waittest.Within(t, committedRow, recordWait, "the outcome was never committed")
	require.Equal(t, attempt, committed.AttemptID)
}

// Activation adoption must use the announced attempt deadline when present
// and the parent window otherwise. Both branches are needed to catch a decoder
// that always discards the announced deadline.
func TestControlActivationRequestAdoptsUnderTheAnnouncedDeadlineOrTheParentWindow(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)

	self.accounts.value = sample.accountRow(account.StateProvisioning)

	parentExpiry := time.UnixMilli(sample.accountM.ExpiresAtUnixMs).UTC()

	announcedControl := sample.activationControl(attemptID(t))
	require.NotZero(t, announcedControl.DeadlineUnixMs, "the fixture must announce a deadline for this branch")

	self.epochOf(t, sample.attestedEpochRow())
	announced := adoptCapturing(t, self)
	frame, err := self.worker.Announce(t.Context(), announcedControl, nil)
	require.Error(t, err, "the stub Adopt error is what stops Announce right after the capture")
	require.Nil(t, frame)

	withDeadline := waittest.Within(t, announced, recordWait, "the announced deadline never reached Adopt")
	require.Equal(t, time.UnixMilli(announcedControl.DeadlineUnixMs).UTC(), withDeadline.ExpiresAt,
		"an announced deadline inside the parent window must bound the adopted attempt")
	require.NotEqual(t, parentExpiry, withDeadline.ExpiresAt,
		"the announced deadline was thirty minutes, not the parent's whole hour")

	noDeadlineControl := announcedControl
	noDeadlineControl.DeadlineUnixMs = 0

	self.epochOf(t, sample.attestedEpochRow())
	fallbackChan := adoptCapturing(t, self)
	frame, err = self.worker.Announce(t.Context(), noDeadlineControl, nil)
	require.Error(t, err)
	require.Nil(t, frame)

	fallback := waittest.Within(t, fallbackChan, recordWait, "the fallback to the parent window never reached Adopt")
	require.Equal(t, parentExpiry, fallback.ExpiresAt,
		"a zero deadline (an older Hub) must still fall back to the account manifest's own window")
}

// adoptCapturing arms one Adopt call that captures the Adoption it was
// handed and refuses with a sentinel error, so Announce stops right there
// without needing runActivation, begin or succeed armed downstream: what
// this test reads is the argument, not the outcome.
func adoptCapturing(t *testing.T, h *harness) <-chan workersannouncementresponder.Adoption {
	t.Helper()

	captured := make(chan workersannouncementresponder.Adoption, 1)
	sentinel := errors.New("adoptCapturing: no further reaction is armed")
	h.ceremonies.EXPECT().Adopt(mock.Anything, mock.Anything).
		Run(func(_ context.Context, adoption workersannouncementresponder.Adoption) { captured <- adoption }).
		Return(nil, sentinel).Once()

	return captured
}

// An activation naming an account this signer never admitted is refused
// not_participant: it is somebody else's workflow, not one this signer can
// hold a share of.
func TestControlActivationRequestRefusesAnUnknownAccount(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)

	self.accounts.value = nil

	frame := self.announce(t, sample.activationControl(attemptID(t)))

	requireRefused(t, frame, pairing.RefusalReasonNotParticipant)
	// No Adopt or RunActivationSelfTest expectation is armed: an unexpected
	// call fails the test by name.
}

// A challenge naming a manifest hash or key epoch this signer did not admit
// is refused before anything is adopted.
func TestControlActivationRequestRefusesAMismatchedManifestOrEpoch(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)

	self.accounts.value = sample.accountRow(account.StateProvisioning)

	attempt := attemptID(t)
	challenge := sample.challenge(attempt)
	challenge.AccountManifestHash = fmt.Sprintf("sha256:%064d", 0)

	frame, err := self.worker.Announce(t.Context(), sample.activationControlFor(challenge, attempt), nil)
	require.NoError(t, err)

	requireRefused(t, frame, pairing.RefusalReasonCheckFailed)
	// No Adopt or RunActivationSelfTest expectation is armed: an unexpected
	// call fails the test by name.
}

// A terminal account makes the adoption door a protocol refusal rather than
// an internal error the relay would redeliver forever. Replaying the exact
// control is stable and cannot reach MPC execution or durable evidence.
func TestActivationRefusesTerminatedAccount(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	attempt := attemptID(t)

	self.accounts.value = sample.accountRow(account.StateFailed)
	// Every announcement re-reads the epoch before it reaches the adoption
	// door, so both deliveries arm their own Epoch call.
	self.epochOf(t, sample.attestedEpochRow())
	self.epochOf(t, sample.attestedEpochRow())
	self.adopt(t, nil, errWrap(errorz.AccountStateInvalid))
	self.adopt(t, nil, errWrap(errorz.AccountStateInvalid))

	first := self.announce(t, sample.activationControl(attempt))
	second := self.announce(t, sample.activationControl(attempt))

	requireRefused(t, first, pairing.RefusalReasonCheckFailed)
	require.Equal(t, first, second)
	// No RunActivationSelfTest expectation is armed: an unexpected call fails
	// the test by name.
	require.Empty(t, self.evidence.recorded)
}

// ---------------------------------------------------------------------------
// The remaining ceremony refusals, one test per arm, for the same reason the
// signing ones are apart: an arm that stops firing, or fires under another's
// words, is a wire answer the Hub acts on.
// ---------------------------------------------------------------------------

// Closing an account between reconciliation deliveries is an ordinary,
// stable protocol refusal. It must not fall out as a worker error, because
// that would make the relay retry the same terminal work indefinitely.
func TestControlAccountManifestRefusesTerminatedAccount(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	withAcceptedVault(self, sample)

	self.accounts.value = sample.accountRow(account.StateFailed)
	self.admissions.startErr = errWrap(errorz.AccountStateInvalid)

	attempt := attemptID(t)
	first := self.announce(t, sample.accountManifestControl(attempt))
	second := self.announce(t, sample.accountManifestControl(attempt))

	requireRefused(t, first, pairing.RefusalReasonCheckFailed)
	require.Equal(t, first, second)
	// No RunDKG expectation is armed: an unexpected call fails the test by
	// name.
	require.Empty(t, self.evidence.recorded)
}

// A fresh identifier the Hub is not entitled to mint over this account epoch
// is an ordinary refusal of a legal question. It is answered and NOT recorded:
// nothing was reused, and filing it as identifier reuse would report the Hub
// for asking something the contract lets it ask.
func TestControlAccountManifestRefusesARemintWithoutRecordingReuse(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	withAcceptedVault(self, sample)

	self.accounts.value = sample.accountRow(account.StateProvisioning)
	self.admissions.startErr = errWrap(account.ErrAttemptNotRemintable)

	attempt := attemptID(t)
	frame := self.announce(t, sample.accountManifestControl(attempt))

	refusal := requireRefused(t, frame, pairing.RefusalReasonCheckFailed)
	require.Empty(t, self.evidence.recorded, "a remint refusal was recorded as identifier reuse")
	// No RunDKG expectation is armed: an unexpected call fails the test by
	// name.
	requireSubject(t, refusal, attemptSubjectOf(t, sample.accountID, attempt))
}

// A fresh identifier blocked only because the PREVIOUS attempt of this epoch
// is still finishing is answered with the retryable code, and nothing about
// the account is ended.
//
// The distinction is the one that decides whether an account survives a peer
// losing its native state: a refusal tells the Hub the work is over at this
// node, while CONTROL_OVERLOAD leaves it due and the same replacement is
// re-announced once the sibling ends. Neither answer runs a second native
// ceremony.
func TestControlAccountManifestAsksTheHubToRetryARemintBlockedByALiveSibling(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	withAcceptedVault(self, sample)

	self.accounts.value = sample.accountRow(account.StateProvisioning)
	self.admissions.startErr = errors.Join(
		errWrap(account.ErrAttemptStillLive), account.ErrAttemptNotRemintable)

	attempt := attemptID(t)
	frame := self.announce(t, sample.accountManifestControl(attempt))

	refusal := requireStreamError(t, frame, pairing.ErrorControlOverload)
	require.Empty(t, self.evidence.recorded, "a busy sibling was recorded as identifier reuse")
	// No RunDKG expectation is armed: an unexpected call fails the test by
	// name — "a refused replacement started a second key generation".
	require.Equal(t, attempt, refusal.AttemptID)
}

// An adoption port that answers (nil, nil) — no attempt and no reason — is a
// defect of this process, not a refusal to put on the wire. It is reported as
// a backend failure, so the control stays due and the log names it; a nil
// error here would be the silence the Hub reads as "nothing to say" and
// redelivers forever.
func TestControlAccountManifestReportsAnAdoptionThatAnsweredNothing(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	withAcceptedVault(self, sample)

	self.accounts.value = sample.accountRow(account.StateProvisioning)
	// No attempt and no error: the port answered nothing at all.
	self.admissions.attempt = nil

	frame, err := self.worker.Announce(t.Context(), sample.accountManifestControl(attemptID(t)), nil)

	require.Nil(t, frame, "a defect of this process was answered on the wire")
	require.ErrorIs(t, err, errorz.BackendFailure)
}

// The loser of a terminal race says nothing: something else moved the row
// terminal between the read and the write, and answered with the reason the
// row now holds. Two frames about one attempt would tell the Hub two stories.
func TestControlAccountManifestSaysNothingWhenAnotherPathAlreadyEndedTheAttempt(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	withAcceptedVault(self, sample)

	attempt := attemptID(t)
	self.accounts.value = sample.accountRow(account.StateProvisioning)

	overdue := sample.attemptRow(attempt, account.AttemptKindDKG, account.AttemptStatePending)
	overdue.ExpiresAt = testNow().Add(-time.Minute)
	self.admissions.attempt = overdue
	// Something else already moved the row terminal: THIS call recorded
	// nothing.
	failed := self.fail(t, false, nil)

	control := sample.accountManifestControl(attempt)
	control.DeadlineUnixMs = testNow().Add(-time.Minute).UnixMilli()

	frame, err := self.worker.Announce(t.Context(), control, nil)

	require.NoError(t, err)
	require.Nil(t, frame, "the loser of a terminal race answered the Hub as well")
	waittest.Within(t, failed, recordWait, "the expiry was never attempted")
	// No RunDKG expectation is armed: an unexpected call fails the test by
	// name — "an expired attempt ran the key generation".
}

// A challenge naming an attempt other than the one the request carries is the
// Hub contradicting its own announcement. It is refused before anything is
// adopted: the challenge is what the self-test signature stands over, and one
// that names another attempt would bind this signer's signature to work the
// frame never asked for.
func TestControlActivationRequestRefusesAChallengeNamingAnotherAttempt(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)

	self.accounts.value = sample.accountRow(account.StateProvisioning)

	// The challenge is built for a DIFFERENT attempt than the control names.
	challenge := sample.challenge(attemptID(t))
	announced := attemptID(t)

	frame, err := self.worker.Announce(
		t.Context(), sample.activationControlFor(challenge, announced), nil)
	require.NoError(t, err)

	refusal := requireRefused(t, frame, pairing.RefusalReasonCheckFailed)
	// No Adopt or RunActivationSelfTest expectation is armed: an unexpected
	// call fails the test by name — "a contradictory challenge adopted an
	// attempt".

	// The attempt the FRAME named, not the one the challenge did: the frame is
	// what the Hub has to terminate, and the challenge is the thing refused.
	requireSubject(t, refusal, attemptSubjectOf(t, sample.accountID, announced))
}

// A challenge above key epoch zero is the self-test of a change, over the
// very manifest hash this signer admitted for the account's key generation
// too: it reaches the judgement and the admission of a change's self-test as
// the frame carried it, is answered by what they came to, and never reaches
// the account's own adoption, epoch or evidence.
func TestAnActivationAboveKeyEpochZeroIsASelfTestOfAChange(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)

	self.accounts.value = sample.accountRow(account.StateProvisioning)

	attempt := attemptID(t)
	challenge := sample.challenge(attempt)
	challenge.KeyEpoch = 1
	control := sample.activationControlFor(challenge, attempt)

	frame, err := self.worker.Announce(t.Context(), control, nil)
	require.NoError(t, err)

	answer := requireNotYet(t, frame, pairing.NotYetReasonWindowLimit)
	requireSubject(t, answer, attemptSubjectOf(t, sample.accountID, attempt))
	require.Equal(t, []transfer.SelfTestRequest{{
		AttemptID: attempt, Challenge: control.Canonical, Quorum: control.QuorumSignerIDs,
		DeadlineUnixMs: control.DeadlineUnixMs,
	}}, self.transfers.judged)
	require.Equal(t, 1, self.transfers.admissionsAsked())
	require.Empty(t, self.evidence.recorded, "a challenge above key epoch zero recorded evidence")
	// No Epoch, Adopt or RunActivationSelfTest expectation is armed: an
	// unexpected call fails the test by name.
}

// An account whose suite this build has no key profile for cannot have its
// challenge validated at all, so the challenge is refused rather than run
// against a profile invented for the occasion. It is a permanent property of
// this build, which is why the answer is terminal.
func TestControlActivationRequestRefusesAnAccountWhoseSuiteHasNoKeyProfile(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)

	unrunnable := sample.accountRow(account.StateProvisioning)
	unrunnable.Suite = "cb-mpc/no-such-suite/v1"
	self.accounts.value = unrunnable

	attempt := attemptID(t)
	frame := self.announce(t, sample.activationControl(attempt))

	refusal := requireRefused(t, frame, pairing.RefusalReasonCheckFailed)
	// No Adopt or RunActivationSelfTest expectation is armed: an unexpected
	// call fails the test by name — "an unrunnable suite adopted an attempt".

	requireSubject(t, refusal, attemptSubjectOf(t, sample.accountID, attempt))
}

// TestAnAccountSignsUnderItsOwnVersionAfterALaterVersionIsFinal checks which
// vault version an account manifest is checked against and handed on with:
// the one it names. With a later version final, an account of the first
// version and an account of the later version both reach admission, and so
// does an account of the first version of a vault in every state the node
// stored before later versions existed — admission refuses those it must,
// as it always did — and of a vault the node joined.
func TestAnAccountSignsUnderItsOwnVersionAfterALaterVersionIsFinal(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		state      vault.State
		namesLater bool
	}{
		"the later final version":                   {vault.StateAccepted, true},
		"the later final version of a joined vault": {vault.StateJoined, true},
	}

	// The first version of an invited vault is not yet decided, and is
	// answered so before admission
	// (TestAKeyGenerationUnderAnUndecidedVersionIsNotYetUndecided).
	for _, state := range []vault.State{
		vault.StateAccepted, vault.StateRejected, vault.StateExpired, vault.StateJoined,
	} {
		cases["the first version of a vault that is "+string(state)] = struct {
			state      vault.State
			namesLater bool
		}{state, false}
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			self := newHarness(t)
			sample := newFixture(t)
			later := sample.laterVersion(t, vault.VersionStatusFinal)

			self.acceptedVaults.byHash = map[string]*vault.Vault{sample.vaultManifest.Hash(): sample.vaultRow(tc.state)}
			self.acceptedVaults.later = map[string]vault.Version{later.VaultHash: later}

			if tc.namesLater {
				sample.accountM.VaultHash = later.VaultHash
				require.NoError(t, sample.accountM.Validate())
			}

			// Admission's own refusal: what is pinned here is that the
			// announcement got that far, under the version it names.
			self.admissions.startErr = errorz.VaultStateInvalid

			frame, err := self.worker.Announce(t.Context(), sample.accountManifestControl(attemptID(t)), nil)
			require.NoError(t, err)
			requireRefused(t, frame, pairing.RefusalReasonCheckFailed)

			require.Len(t, self.admissions.started, 1, "the account manifest did not reach admission")
			require.Equal(t, sample.accountM.VaultHash, self.admissions.started[0].Manifest.VaultHash)
		})
	}
}

// TestAnAccountNamingAVersionOffTheChainAuthorisesNothing checks that an
// account manifest naming a later vault version in any status but final, or
// the first version of a vault the node is still joining, is answered before
// admission with exactly the answer a vault hash the node never stored gets:
// a version the node does not hold as final.
func TestAnAccountNamingAVersionOffTheChainAuthorisesNothing(t *testing.T) {
	t.Parallel()

	attempt := attemptID(t)

	announce := func(t *testing.T, bend func(self *harness, sample *fixture)) pairing.Answer {
		t.Helper()

		self := newHarness(t)
		sample := newFixture(t)
		self.acceptedVaults.byHash = map[string]*vault.Vault{
			sample.vaultManifest.Hash(): sample.vaultRow(vault.StateAccepted),
		}

		bend(self, sample)
		require.NoError(t, sample.accountM.Validate())

		frame, err := self.worker.Announce(t.Context(), sample.accountManifestControl(attempt), nil)
		require.NoError(t, err)
		refusal := *requireNotYet(t, frame, pairing.NotYetReasonVaultVersionBehind)
		require.Empty(t, self.admissions.started, "an account manifest off the chain reached admission")

		return refusal
	}

	unknown := announce(t, func(_ *harness, sample *fixture) {
		sample.accountM.VaultHash = fingerprintHash(0x5a)
	})

	cases := map[string]func(t *testing.T) func(self *harness, sample *fixture){
		"the first version of a joining vault": func(*testing.T) func(self *harness, sample *fixture) {
			return func(self *harness, sample *fixture) {
				self.acceptedVaults.byHash[sample.vaultManifest.Hash()] = sample.vaultRow(vault.StateJoining)
			}
		},
	}

	// A withdrawn or expired version never becomes final, and is refused
	// instead (TestAKeyGenerationUnderAVersionThatNeverBecomesFinalIsCheckFailed).
	for _, status := range vault.VersionStatusValues() {
		if status == vault.VersionStatusFinal || status == vault.VersionStatusWithdrawn ||
			status == vault.VersionStatusExpiredOnly {
			continue
		}

		cases["a later version that is "+string(status)] = func(t *testing.T) func(self *harness, sample *fixture) {
			t.Helper()

			return func(self *harness, sample *fixture) {
				later := sample.laterVersion(t, status)
				self.acceptedVaults.later = map[string]vault.Version{later.VaultHash: later}
				sample.accountM.VaultHash = later.VaultHash
			}
		}
	}

	for name, bend := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			require.Equal(t, unknown, announce(t, bend(t)),
				"the refusal differs from the one for a vault hash the node never stored")
		})
	}
}

// fingerprintHash is a well-formed hash no fixture stores.
func fingerprintHash(seed byte) string { return string(fingerprint(seed)) }

// A control the transport refuses for breaking the relay schema, but whose
// artifact still names its subject, is refused check_failed about that
// subject: a self-test about the challenge's account and the frame's attempt,
// a certificate about its account, key epoch and hash, an invitation about
// its vault version.
func TestASchemaBrokenControlIsRefusedAboutTheSubjectItsArtifactNames(t *testing.T) {
	t.Parallel()

	sample := newFixture(t)
	attempt := attemptID(t)
	certificate := sample.certificate(t)

	version, err := pairing.VaultVersionSubject(ids.VaultID(sample.vaultID), sample.vaultManifest.Hash())
	require.NoError(t, err)

	cases := map[string]struct {
		control pairing.Control
		subject pairing.AnswerSubject
	}{
		"an activation request": {
			control: sample.activationControl(attempt),
			subject: attemptSubjectOf(t, sample.accountID, attempt),
		},
		"an account certificate": {
			control: sample.certificateControl(certificate, nil),
			subject: certificateSubjectOf(t, certificate),
		},
		"a vault invitation": {control: sample.vaultControl(), subject: version},
	}

	for name, tc := range cases {
		frame := workersannouncementresponder.CheckFailedAnswer(tc.control)
		refusal := requireRefused(t, frame, pairing.RefusalReasonCheckFailed)
		requireSubject(t, refusal, tc.subject)
		require.False(t, refusal.FromBytesAlone, name)
	}
}

// ---------------------------------------------------------------------------
// What a key generation and a self-test are answered when this node lacks the
// state they need.
// ---------------------------------------------------------------------------

// A key generation that would exceed this signer's limit of accounts is
// refused account_limit about the session the frame names, and records no
// evidence.
func TestAKeyGenerationAtTheLimitIsAccountLimit(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	withAcceptedVault(self, sample)
	self.admissions.startErr = errWrap(errorz.SignerMaxAccountsReached)

	attempt := attemptID(t)
	refusal := requireRefused(t, self.announce(t, sample.accountManifestControl(attempt)),
		pairing.RefusalReasonAccountLimit)
	requireSubject(t, refusal, attemptSubjectOf(t, sample.accountID, attempt))
	require.Empty(t, self.evidence.recorded)
}

// A key generation under a first version this signer's managers have not
// decided is not yet taken: the version is undecided. Nothing is admitted.
func TestAKeyGenerationUnderAnUndecidedVersionIsNotYetUndecided(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	self.acceptedVaults.byHash = map[string]*vault.Vault{
		sample.vaultManifest.Hash(): sample.vaultRow(vault.StateInvited),
	}

	attempt := attemptID(t)
	answer := requireNotYet(t, self.announce(t, sample.accountManifestControl(attempt)),
		pairing.NotYetReasonVersionUndecided)
	requireSubject(t, answer, attemptSubjectOf(t, sample.accountID, attempt))
	require.Empty(t, self.admissions.started, "a manifest under an undecided version reached admission")
}

// A key generation in a vault this signer holds no seat in is refused
// not_participant: admission says so beside its refusal of the version.
func TestAKeyGenerationWithoutASeatIsNotParticipant(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	withAcceptedVault(self, sample)
	self.admissions.startErr = errors.Join(errorz.VaultNotParticipant, errorz.VaultStateInvalid)

	attempt := attemptID(t)
	refusal := requireRefused(t, self.announce(t, sample.accountManifestControl(attempt)),
		pairing.RefusalReasonNotParticipant)
	requireSubject(t, refusal, attemptSubjectOf(t, sample.accountID, attempt))
	require.Empty(t, self.evidence.recorded)
}

// A self-test quorum that is not strictly ascending by signer id bytes is
// refused check_failed before anything is read or adopted: the node never
// sorts the hub's list itself.
func TestASelfTestQuorumNotAscendingIsCheckFailed(t *testing.T) {
	t.Parallel()

	for name, order := range map[string][]int{"descending": {1, 0}, "one signer twice": {0, 0}} {
		self := newHarness(t)
		sample := newFixture(t)
		self.accounts.value = sample.accountRow(account.StateProvisioning)

		attempt := attemptID(t)
		control := sample.activationControl(attempt)
		control.QuorumSignerIDs = []ids.SignerID{sample.roster[order[0]], sample.roster[order[1]]}

		refusal := requireRefused(t, self.announce(t, control), pairing.RefusalReasonCheckFailed)
		requireSubject(t, refusal, attemptSubjectOf(t, sample.accountID, attempt))
		// No Epoch, Adopt or RunActivationSelfTest expectation is armed: an
		// unexpected call fails the test by name.
		require.Empty(t, self.evidence.recorded, name)
	}
}

// A self-test of a key epoch whose share this node's key generation has not
// produced yet is not yet taken: the account state is behind. One whose key
// generation failed here, or whose share is gone, has no share to test.
func TestASelfTestWithoutTheShareYetIsNotYetBehind(t *testing.T) {
	t.Parallel()

	for _, state := range []account.EpochState{account.EpochStatePreparing, account.EpochStateMaterialPending} {
		self := newHarness(t)
		sample := newFixture(t)
		self.accounts.value = sample.accountRow(account.StateProvisioning)

		epoch := sample.epochRow()
		epoch.State = state
		self.epochOf(t, epoch)

		attempt := attemptID(t)
		answer := requireNotYet(t, self.announce(t, sample.activationControl(attempt)),
			pairing.NotYetReasonAccountStateBehind)
		requireSubject(t, answer, attemptSubjectOf(t, sample.accountID, attempt))
	}

	for _, state := range []account.EpochState{
		account.EpochStateFailed, account.EpochStateQuarantined, account.EpochStateRetired,
	} {
		self := newHarness(t)
		sample := newFixture(t)
		self.accounts.value = sample.accountRow(account.StateProvisioning)

		epoch := sample.epochRow()
		epoch.State = state
		self.epochOf(t, epoch)

		attempt := attemptID(t)
		refusal := requireRefused(t, self.announce(t, sample.activationControl(attempt)), pairing.RefusalReasonNoShare)
		requireSubject(t, refusal, attemptSubjectOf(t, sample.accountID, attempt))
	}
}

// A key generation under a later vault version this signer holds as one that
// never becomes final -- withdrawn (rejected, revoked or replaced) or expired
// before every participant accepted it -- is refused check_failed. Nothing is
// admitted.
func TestAKeyGenerationUnderAVersionThatNeverBecomesFinalIsCheckFailed(t *testing.T) {
	t.Parallel()

	for _, status := range []vault.VersionStatus{vault.VersionStatusWithdrawn, vault.VersionStatusExpiredOnly} {
		self := newHarness(t)
		sample := newFixture(t)
		withAcceptedVault(self, sample)

		later := sample.laterVersion(t, status)
		self.acceptedVaults.later = map[string]vault.Version{later.VaultHash: later}
		sample.accountM.VaultHash = later.VaultHash
		require.NoError(t, sample.accountM.Validate())

		attempt := attemptID(t)
		refusal := requireRefused(t, self.announce(t, sample.accountManifestControl(attempt)),
			pairing.RefusalReasonCheckFailed)
		requireSubject(t, refusal, attemptSubjectOf(t, sample.accountID, attempt))
		require.Empty(t, self.admissions.started, "%s: the manifest reached admission", status)
	}
}
