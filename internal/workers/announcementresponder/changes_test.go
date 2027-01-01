package announcementresponder_test

import (
	"context"
	"sync"
	"testing"

	"github.com/gokern/null"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
)

// stubTransfers is the admission of change runs: it records the frames it
// was asked about and answers what the case set.
type stubTransfers struct {
	mu       sync.Mutex
	frames   []transfer.ChangeFrame
	admitted transfer.Admitted
	err      error
}

func (s *stubTransfers) AdmitChange(_ context.Context, frame transfer.ChangeFrame) (transfer.Admitted, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.frames = append(s.frames, frame)

	return s.admitted, s.err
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

// A new run is answered by the run, not by its admission: nothing is said.
func TestANewChangeRunIsNotAnswered(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	attempt := attemptID(t)
	replaced := attemptID(t)
	self.transfers.admitted = transfer.Admitted{
		Decision: transfer.ChangeDecision{Outcome: transfer.OutcomeAdmitted, Role: transfer.RoleStays},
		Run:      changeRun(attempt, account.AttemptStatePending), Replaced: &replaced,
	}

	require.Nil(t, self.announce(t, sample.changeControl(attempt)))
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

// A failure of the admission is no answer: the frame stays due.
func TestAFailedChangeAdmissionIsNoAnswer(t *testing.T) {
	t.Parallel()

	self := newHarness(t)
	sample := newFixture(t)
	self.transfers.err = context.DeadlineExceeded

	_, err := self.worker.Announce(t.Context(), sample.changeControl(attemptID(t)), nil)
	require.ErrorIs(t, err, context.DeadlineExceeded)
}

// changeRun is a change run of attempt in state.
func changeRun(attempt ids.AttemptID, state account.AttemptState) *account.Attempt {
	return &account.Attempt{AttemptID: attempt, Kind: account.AttemptKindChange, KeyEpoch: 2, State: state}
}
