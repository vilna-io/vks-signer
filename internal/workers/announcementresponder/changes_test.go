package announcementresponder_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/gokern/null"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/testutil/waittest"
	workersannouncementresponder "github.com/vilna-io/vks-signer/internal/workers/announcementresponder"
)

// stubTransfers is the admission of change runs: it records the frames it
// was asked about and answers what the case set.
type stubTransfers struct {
	mu       sync.Mutex
	frames   []transfer.ChangeFrame
	admitted transfer.Admitted
	err      error
	// stored is the row StoreChange answers with, and outcomes what it was
	// handed.
	stored   *account.Attempt
	outcomes []transfer.ChangeOutcome
	// judge and admit answer the self-test requests of changes, nil to let
	// every request go on and admit none; requests are what each was asked.
	judge              func(transfer.SelfTestRequest) transfer.SelfTestAdmitted
	admit              func(transfer.SelfTestRequest) transfer.SelfTestAdmitted
	judged             []transfer.SelfTestRequest
	selfTestAdmissions []transfer.SelfTestRequest
	// accepted answers the drafts above key epoch zero, and drafts are the
	// drafts it was asked about.
	accepted transfer.Accepted
	drafts   []*artifacts.AccountCertificate
	// taken answers the final certificates, and finals are the finals it was
	// asked about.
	taken  transfer.Final
	finals []*artifacts.AccountCertificate
}

func (s *stubTransfers) TakeFinal(
	_ context.Context, _ ids.AccountID, final *artifacts.AccountCertificate,
) (transfer.Final, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.finals = append(s.finals, final)

	return s.taken, nil
}

func (s *stubTransfers) AcceptDraft(
	_ context.Context, _ ids.AccountID, draft *artifacts.AccountCertificate,
) (transfer.Accepted, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.drafts = append(s.drafts, draft)

	return s.accepted, nil
}

func (s *stubTransfers) JudgeSelfTest(
	_ context.Context, request transfer.SelfTestRequest,
) (transfer.SelfTestAdmitted, error) {
	s.mu.Lock()
	s.judged = append(s.judged, request)
	judge := s.judge
	s.mu.Unlock()

	if judge == nil {
		return transfer.SelfTestAdmitted{}, nil
	}

	return judge(request), nil
}

func (s *stubTransfers) AdmitSelfTest(
	_ context.Context, request transfer.SelfTestRequest,
) (transfer.SelfTestAdmitted, error) {
	s.mu.Lock()
	s.selfTestAdmissions = append(s.selfTestAdmissions, request)
	admit := s.admit
	s.mu.Unlock()

	if admit == nil {
		return transfer.SelfTestAdmitted{Refused: transfer.SelfTestReasonSelfTestLimit}, nil
	}

	return admit(request), nil
}

func (s *stubTransfers) StoreChange(_ context.Context, outcome transfer.ChangeOutcome) (*account.Attempt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.outcomes = append(s.outcomes, outcome)

	return s.stored, nil
}

func (s *stubTransfers) AdmitChange(_ context.Context, frame transfer.ChangeFrame) (transfer.Admitted, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.frames = append(s.frames, frame)

	return s.admitted, s.err
}

// admissionsAsked is how many self-test requests reached the admission.
func (s *stubTransfers) admissionsAsked() int {
	s.mu.Lock()
	defer s.mu.Unlock()

	return len(s.selfTestAdmissions)
}

// changeControl is an account manifest frame of a change of the fixture's
// account at key epoch 2 from the base at 1, run by two signers, listing one
// proof.
func (f *fixture) changeControl(attemptID ids.AttemptID) pairing.Control {
	manifest := f.accountM
	manifest.KeyEpoch = 2

	control := f.accountManifestControl(attemptID)
	control.Canonical, control.KeyEpoch, control.BaseKeyEpoch = manifest.Canonical(), 2, 1
	control.QuorumSignerIDs = []ids.SignerID{ids.NewSignerID(), ids.NewSignerID()}
	control.SpentEpochProofs = []pairing.SignedArtifact{{Canonical: []byte("proof"), IdentitySignature: []byte("sig")}}

	return control
}

// A frame above key epoch zero is a change: it reaches the admission of
// change runs as the hub delivered it, and never the admission of a key
// generation.
func TestAManifestAboveKeyEpochZeroIsAChange(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	control := sample.changeControl(attemptID(t))
	self.transfers.admitted = transfer.Admitted{
		Decision: transfer.ChangeDecision{Outcome: transfer.OutcomeRefused, Reason: transfer.ReasonBaseNotYet},
	}

	requireNotYet(t, self.announce(t, control), pairing.NotYetReasonAccountStateBehind)
	require.Empty(t, self.admissions.started, "a change reached the admission of a key generation")

	require.Len(t, self.transfers.frames, 1)
	frame := self.transfers.frames[0]
	require.Equal(t, control.AccountID, frame.AccountID)
	require.Equal(t, control.AttemptID, frame.AttemptID)
	require.Equal(t, control.Canonical, frame.Manifest)
	require.NotNil(t, frame.Decoded)
	require.Equal(t, uint64(2), frame.Decoded.KeyEpoch)
	require.Equal(t, control.KeyEpoch, frame.KeyEpoch)
	require.Equal(t, control.BaseKeyEpoch, frame.BaseKeyEpoch)
	require.Equal(t, control.QuorumSignerIDs, frame.Quorum)
	require.Equal(t, control.SpentEpochProofs, frame.Proofs)
	require.Equal(t, control.StartsAtUnixMs, frame.StartsAtUnixMs)
	require.Equal(t, control.DeadlineUnixMs, frame.DeadlineUnixMs)
}

// A manifest that does not decode reaches the admission as bytes with no
// decoding, for the judgement to refuse, and the refusal names the frame's
// own attempt.
func TestAChangeWhoseManifestDoesNotDecodeIsJudged(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	attempt := attemptID(t)
	control := sample.changeControl(attempt)
	control.Canonical = []byte("not a manifest")
	self.transfers.admitted = transfer.Admitted{
		Decision: transfer.ChangeDecision{Outcome: transfer.OutcomeRefused, Reason: transfer.ReasonManifestInvalid},
	}

	refusal := requireRefused(t, self.announce(t, control), pairing.RefusalReasonCheckFailed)
	requireSubject(t, refusal, attemptSubjectOf(t, sample.accountID, attempt))
	require.Len(t, self.transfers.frames, 1)
	require.Nil(t, self.transfers.frames[0].Decoded)
}

// admittedChange is an admission of a new run of attempt, by a holder that
// stays, with what the run runs under.
func admittedChange(attempt ids.AttemptID, replaced *ids.AttemptID) transfer.Admitted {
	return transfer.Admitted{
		Decision: transfer.ChangeDecision{Outcome: transfer.OutcomeAdmitted, Role: transfer.RoleStays},
		Run:      changeRun(attempt, account.AttemptStatePending), Replaced: replaced,
		Inputs: &transfer.RunInputs{
			Manifest: &artifacts.AccountManifest{KeyEpoch: 2},
			Base:     &artifacts.AccountCertificate{KeyEpoch: 1},
			Quorum:   []ids.SignerID{ids.NewSignerID(), ids.NewSignerID()},
		},
	}
}

// runChange arms one native change run, answering with the canned result or
// error and handing the run it received back over its own channel.
func (h *harness) runChange(
	t *testing.T, result workersannouncementresponder.ChangeResult, err error,
) <-chan workersannouncementresponder.ChangeRun {
	t.Helper()

	received := make(chan workersannouncementresponder.ChangeRun, 1)
	h.execution.EXPECT().RunChange(mock.Anything, mock.Anything).
		Run(func(_ context.Context, run workersannouncementresponder.ChangeRun) { received <- run }).
		Return(result, noopRelease, err).Once()

	return received
}

// A new run begins and runs at once, under what its admission read, and is
// answered from the row the unit that stored its outcome left: the stored
// attestation, byte for byte.
func TestANewChangeRunIsAnsweredFromTheRowItsStoreLeft(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	attempt := attemptID(t)
	admitted := admittedChange(attempt, nil)
	self.transfers.admitted = admitted

	attestation := sample.keyAttestation(t, attempt)
	material := &account.Material{AttemptID: attempt, KeyEpoch: 2}
	begun := self.begin(t)
	received := self.runChange(t, workersannouncementresponder.ChangeResult{
		Attestation: attestation, Material: material,
	}, nil)
	stored := changeRun(attempt, account.AttemptStateSucceeded)
	stored.ResponseBytes = artifact.SignedResponse(attestation).Encode()
	self.transfers.stored = stored

	response := requireResponse(t, self.announce(t, sample.changeControl(attempt)), pairing.ResponseKeyAttestation)
	require.Equal(t, attestation.Canonical, response.Artifact.Canonical)
	require.Equal(t, attestation.IdentitySignature, response.Artifact.IdentitySignature)

	require.Equal(t, attempt, waittest.Within(t, begun, recordWait, "the run was never begun"))

	run := waittest.Within(t, received, recordWait, "the run never ran")
	require.Equal(t, admitted.Run, run.Attempt)
	require.True(t, run.Stays)
	require.Equal(t, admitted.Inputs.Quorum, run.Quorum)
	require.Same(t, admitted.Inputs.Base, run.Base)

	require.Len(t, self.transfers.outcomes, 1)
	require.Equal(t, attempt, self.transfers.outcomes[0].AttemptID)
	// Compared to a bool: a failing assertion never prints a share.
	handed := material == self.transfers.outcomes[0].Material
	require.True(t, handed, "the store was handed another share")
	require.Equal(t, artifact.SignedResponse(attestation), self.transfers.outcomes[0].Response)
}

// A run the store unit ended is answered by that end, not by the
// attestation its native work produced.
func TestAChangeRunEndedByItsStoreIsAnsweredByItsEnd(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	attempt := attemptID(t)
	self.transfers.admitted = admittedChange(attempt, nil)
	self.begin(t)
	self.runChange(t, workersannouncementresponder.ChangeResult{
		Attestation: sample.keyAttestation(t, attempt), Material: &account.Material{},
	}, nil)

	ended := changeRun(attempt, account.AttemptStateFailed)
	ended.ErrorCode = null.From(string(account.AttemptFailureVersionLeft))
	self.transfers.stored = ended

	refusal := requireRefused(t, self.announce(t, sample.changeControl(attempt)), pairing.RefusalReasonVersionLeft)
	requireSubject(t, refusal, attemptSubjectOf(t, sample.accountID, attempt))
}

// A run the admission ended in favour of a new one stops its native work:
// its session leaves the relay before the new run starts.
func TestReplacingALiveRunAbortsItsSessionThroughTheRelay(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	replaced := attemptID(t)
	binding := abortTestBinding(replaced)
	binding.Kind = account.AttemptKindChange
	openAbortTestAttempt(t, self, binding)
	require.True(t, self.relay.Registered(replaced))

	attempt := attemptID(t)
	self.transfers.admitted = admittedChange(attempt, &replaced)
	self.begin(t)
	self.runChange(t, workersannouncementresponder.ChangeResult{}, pairing.ErrRosterUntrusted)
	self.fail(t, true, nil)

	requireRefused(t, self.announce(t, sample.changeControl(attempt)), pairing.RefusalReasonAttemptFailed)
	require.False(t, self.relay.Registered(replaced), "the replaced run's session stayed in the relay")
}

// A native failure of a run ends it with the failure it earns, and the run
// is answered so: a key that differs from the base's is public_key_mismatch,
// and a version the node left is version_left.
func TestAFailedChangeRunEndsWithItsFailure(t *testing.T) {
	t.Parallel()

	for cause, failure := range map[error]account.AttemptFailure{
		mpc.ErrPublicKeyMismatch: account.AttemptFailurePublicKeyMismatch,
		mpc.ErrVersionLeft:       account.AttemptFailureVersionLeft,
		mpc.ErrLibraryFailed:     account.AttemptFailureLibraryFailed,
	} {
		self := newHarness(t)
		sample := newFixture(t)
		attempt := attemptID(t)
		self.transfers.admitted = admittedChange(attempt, nil)
		self.begin(t)
		self.runChange(t, workersannouncementresponder.ChangeResult{}, cause)
		failed := self.fail(t, true, nil)

		frame := self.announce(t, sample.changeControl(attempt))

		row := waittest.Within(t, failed, recordWait, "the run was never ended")
		require.Equal(t, failure, row.failure, "%v", cause)
		require.NotNil(t, frame)
		require.Empty(t, self.transfers.outcomes, "a failed run reached the store")
	}
}

// A repeat is answered from the run it repeats: silence while it is pending
// or running, the verdict its row earns once it ended.
func TestARepeatedChangeIsAnsweredFromItsRun(t *testing.T) {
	t.Parallel()

	for _, state := range []account.AttemptState{account.AttemptStatePending, account.AttemptStateRunning} {
		self := newHarness(t)
		sample := newFixture(t)
		attempt := attemptID(t)
		self.transfers.admitted = transfer.Admitted{
			Decision: transfer.ChangeDecision{Outcome: transfer.OutcomeRepeat}, Run: changeRun(attempt, state),
		}

		require.Nil(t, self.announce(t, sample.changeControl(attempt)), "a %s run was answered", state)
	}

	self := newHarness(t)
	sample := newFixture(t)
	attempt := attemptID(t)
	ended := changeRun(attempt, account.AttemptStateFailed)
	ended.ErrorCode = null.From(string(account.AttemptFailureVersionLeft))
	self.transfers.admitted = transfer.Admitted{
		Decision: transfer.ChangeDecision{Outcome: transfer.OutcomeRepeat},
		Run:      ended,
	}

	refusal := requireRefused(t, self.announce(t, sample.changeControl(attempt)), pairing.RefusalReasonVersionLeft)
	requireSubject(t, refusal, attemptSubjectOf(t, sample.accountID, attempt))
}

// A repeat of a run this process does not run, whose deadline passed, ends
// the run as expired and is told so.
func TestARepeatOfARunPastItsDeadlineEndsIt(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	attempt := attemptID(t)
	run := changeRun(attempt, account.AttemptStateRunning)
	run.ExpiresAt = testNow().Add(-time.Minute)
	self.transfers.admitted = transfer.Admitted{
		Decision: transfer.ChangeDecision{Outcome: transfer.OutcomeRepeat},
		Run:      run,
	}
	failed := self.fail(t, true, nil)

	requireRefused(t, self.announce(t, sample.changeControl(attempt)), pairing.RefusalReasonAttemptFailed)

	row := waittest.Within(t, failed, recordWait, "the run was never ended")
	require.Equal(t, account.AttemptStateExpired, row.state)
	require.Equal(t, account.AttemptFailureDeadlinePassed, row.failure)
}

// A failure of the admission is no answer: the frame stays due.
func TestAFailedChangeAdmissionIsNoAnswer(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	self.transfers.err = context.DeadlineExceeded

	_, err := self.worker.Announce(t.Context(), sample.changeControl(attemptID(t)), nil)
	require.ErrorIs(t, err, context.DeadlineExceeded)
}

// changeRun is a change run of attempt in state, within its deadline.
func changeRun(attempt ids.AttemptID, state account.AttemptState) *account.Attempt {
	return &account.Attempt{
		AttemptID: attempt, Kind: account.AttemptKindChange, KeyEpoch: 2, State: state,
		ExpiresAt: testNow().Add(time.Hour),
	}
}

// A change run keeps the deadline of the frame that admitted it: a later
// deadline announced for it moves nothing and reads no row.
func TestALeaseExtensionDoesNothingForAChangeRun(t *testing.T) {
	t.Parallel()

	h := newHarness(t)
	sample := newFixture(t)
	attempt := attemptID(t)
	originalMs := testNow().Add(time.Minute).UnixMilli()
	openLeaseTestAttempt(t, h, ids.AccountID(sample.accountID), attempt, account.AttemptKindChange, originalMs)

	require.NoError(t, h.worker.ExtendLease(t.Context(), attempt, testNow().Add(time.Hour).UnixMilli()))

	deadline, live := h.relay.DeadlineUnixMsForTest(attempt)
	require.True(t, live)
	require.Equal(t, originalMs, deadline)
}

// A repeat of a run this process runs is silence, and does not end it, even
// when the run's stored deadline has passed: the run's own lease ends it.
func TestARepeatOfARegisteredRunIsSilentAndEndsNothing(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	attempt := attemptID(t)
	binding := abortTestBinding(attempt)
	binding.Kind = account.AttemptKindChange
	openAbortTestAttempt(t, self, binding)

	run := changeRun(attempt, account.AttemptStateRunning)
	run.ExpiresAt = testNow().Add(-time.Minute)
	self.transfers.admitted = transfer.Admitted{
		Decision: transfer.ChangeDecision{Outcome: transfer.OutcomeRepeat},
		Run:      run,
	}

	require.Nil(t, self.announce(t, sample.changeControl(attempt)))
	require.True(t, self.relay.Registered(attempt), "a repeat ended a run this process runs")
}

// A run whose row a unit ended between the relay's first read and its
// registration is refused once registered, and does not stay registered:
// an Abort that found nothing to end cannot leave it running beside the run
// that replaced it.
func TestARunEndedBeforeItRegistersIsRefusedAfterRegistering(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	attempt := attemptID(t)
	binding := abortTestBinding(attempt)
	binding.Kind = account.AttemptKindChange

	replaced := changeRun(attempt, account.AttemptStateFailed)
	replaced.ErrorCode = null.From(string(account.AttemptFailureReplaced))
	self.ceremonies.EXPECT().Attempt(mock.Anything, attempt).Return(nil, false, nil).Once()
	self.ceremonies.EXPECT().Attempt(mock.Anything, attempt).Return(replaced, true, nil).Once()

	_, err := self.relay.Open(t.Context(), binding, pairing.Roster{}, ids.NewSignerID())
	require.ErrorIs(t, err, workersannouncementresponder.ErrAttemptRowSettled)
	require.False(t, self.relay.Registered(attempt))
}
