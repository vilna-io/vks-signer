//nolint:testpackage // holds the unexported answer tables to the closed sets they map.
package announcementresponder

import (
	"testing"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/testutil/factories/faketransaction"
)

// allAttemptFrames is every frame kind an attempt's verdict answers.
func allAttemptFrames() []attemptFrame {
	return []attemptFrame{frameKeyGeneration, frameChange, frameSelfTest, frameSigning, frameEnvelope}
}

// Every terminal attempt state earns the verdict it must, on every frame: a
// run that ended without a result is refused attempt_failed. A live or
// succeeded run has no row of its own, and a failed run is answered by its
// failure.
func TestEveryTerminalAttemptStateHasOneVerdict(t *testing.T) {
	t.Parallel()

	for _, state := range account.AttemptStateValues() {
		verdict, own := attemptStateVerdicts[state]

		switch state {
		case account.AttemptStatePending, account.AttemptStateRunning, account.AttemptStateSucceeded:
			require.False(t, own, "%s has a verdict, but a run that is live or succeeded is not refused", state)
		case account.AttemptStateFailed:
			require.False(t, own, "a failed attempt is answered by its failure, not by its state")
		case account.AttemptStateExpired, account.AttemptStateNativeStateLost:
			require.True(t, own, "terminal state %s has no verdict", state)
			require.Equal(t, pairing.Refused(pairing.RefusalReasonAttemptFailed), verdict, "state %s", state)

			for _, frame := range allAttemptFrames() {
				require.Equal(t, verdict, attemptVerdict(&account.Attempt{State: state}, frame),
					"state %s on frame %d", state, frame)
			}
		default:
			t.Fatalf("attempt state %s has no case here", state)
		}
	}

	require.Len(t, attemptStateVerdicts, 2, "a verdict names a state the set does not declare")
}

// Every frame kind says whether its row of the contract's table lists
// VERSION_LEFT, and every recorded failure earns exactly one verdict on every
// frame: version_left only where the row lists it, attempt_failed everywhere
// else.
func TestEveryAttemptFailureHasOneVerdictOnEveryFrame(t *testing.T) {
	t.Parallel()

	require.Len(t, versionLeftAnswered, len(allAttemptFrames()), "a frame kind has no row")
	require.Len(t, attemptFailureVerdicts, len(account.AttemptFailureValues()))

	listsVersionLeft := map[attemptFrame]bool{
		frameKeyGeneration: false, frameChange: true, frameSelfTest: true, frameSigning: false, frameEnvelope: false,
	}

	for _, frame := range allAttemptFrames() {
		allowed, known := versionLeftAnswered[frame]
		require.True(t, known, "frame %d has no row", frame)
		require.Equal(t, listsVersionLeft[frame], allowed, "frame %d", frame)

		for _, failure := range account.AttemptFailureValues() {
			want := pairing.Refused(pairing.RefusalReasonAttemptFailed)
			if failure == account.AttemptFailureVersionLeft && listsVersionLeft[frame] {
				want = pairing.Refused(pairing.RefusalReasonVersionLeft)
			}

			require.Equal(t, want, failureVerdict(failure, frame), "failure %s on frame %d", failure, frame)

			row := &account.Attempt{State: account.AttemptStateFailed, ErrorCode: null.From(failure.String())}
			require.Equal(t, want, attemptVerdict(row, frame), "a failed row of %s on frame %d", failure, frame)
		}
	}

	unreadable := &account.Attempt{State: account.AttemptStateFailed, ErrorCode: null.From("UNREADABLE")}
	require.Equal(t, pairing.Refused(pairing.RefusalReasonAttemptFailed), attemptVerdict(unreadable, frameChange),
		"a failure the node cannot read is still a run that ended without a result")
}

// An attempt row names the frame kind that runs it.
func TestEveryAttemptKindNamesTheFrameThatRunsIt(t *testing.T) {
	t.Parallel()

	require.Equal(t, frameKeyGeneration, frameOf(&account.Attempt{Kind: account.AttemptKindDKG, KeyEpoch: 0}))
	require.Equal(t, frameChange, frameOf(&account.Attempt{Kind: account.AttemptKindDKG, KeyEpoch: 2}))
	require.Equal(t, frameSelfTest, frameOf(&account.Attempt{Kind: account.AttemptKindActivation}))
	require.Equal(t, frameSigning, frameOf(&account.Attempt{Kind: account.AttemptKindSigning}))
}

// Every refusal of an intent earns the verdict it must, and only the refusal
// a function of the bytes alone is the one marked to be replayed.
func TestEveryIntentRefusalHasOneVerdict(t *testing.T) {
	t.Parallel()

	checkFailed := pairing.Refused(pairing.RefusalReasonCheckFailed)
	want := map[intentRefusal]pairing.Verdict{
		intentMalformed:     checkFailed,
		intentInvalid:       checkFailed,
		intentConflicting:   checkFailed,
		intentOutOfWindow:   checkFailed,
		intentUnknownState:  pairing.Refused(pairing.RefusalReasonNotParticipant),
		intentNotApproved:   checkFailed,
		intentAttemptReused: checkFailed,
		intentSignerExpired: pairing.Refused(pairing.RefusalReasonAttemptFailed),
	}

	require.Equal(t, want, intentVerdicts)
	require.Equal(t, intentMalformed, intentFromBytesAlone)

	subject, err := pairing.IntentSubject(ids.AccountID(uuid.New()), ids.IntentID(uuid.New()))
	require.NoError(t, err)

	about := announcement{Control: pairing.Control{Class: pairing.ControlTransactionDecision}, subject: subject}

	for refusal := range want {
		frame := refuseIntent(refusal, "a test", about)
		require.NotNil(t, frame)
		require.Equal(t, refusal == intentMalformed, frame.Answer.FromBytesAlone,
			"intent refusal %d: the mark that the bytes alone decide drifted", refusal)
	}
}

// The answer frame is built from a complete subject or not at all: a subject
// the node could not decode far enough to name is dropped, never sent naming
// half of one. A stored statement answers only a certificate. No answer is
// marked as the bytes' own unless its builder says so.
func TestAnAnswerFrameNamesACompleteSubjectOrNothing(t *testing.T) {
	t.Parallel()

	accountID, attemptID := ids.AccountID(uuid.New()), ids.AttemptID(uuid.New())

	subject, err := pairing.AttemptSubject(accountID, attemptID)
	require.NoError(t, err)

	frame := answerFrame(subject, pairing.Refused(pairing.RefusalReasonCheckFailed))
	require.NotNil(t, frame)
	require.Equal(t, pairing.SignerFrameAnswer, frame.Kind)
	require.Equal(t, subject, frame.Answer.Subject)
	require.False(t, frame.Answer.FromBytesAlone)

	require.Nil(t, answerFrame(pairing.AnswerSubject{}, pairing.Refused(pairing.RefusalReasonCheckFailed)),
		"an answer naming no subject was built")

	stored := pairing.SignedArtifact{Canonical: []byte("stored"), IdentitySignature: []byte("signature")}
	require.Nil(t, storedFrame(subject, stored), "a stored statement answered an attempt")

	certificate, err := pairing.CertificateSubject(accountID, 0,
		"sha256:2222222222222222222222222222222222222222222222222222222222222222")
	require.NoError(t, err)

	frame = storedFrame(certificate, stored)
	require.NotNil(t, frame)
	require.Equal(t, &stored, frame.Answer.Stored)
}

// A control the transport refuses before any reaction runs is refused
// check_failed about the subject the frame names: its own fields for a
// manifest and a closure, its own artifact for the rest. A frame that names no
// subject earns no answer.
func TestACheckFailedControlIsRefusedAboutTheSubjectItNames(t *testing.T) {
	t.Parallel()

	attemptID := ids.AttemptID(uuid.New())
	intent := faketransaction.Intent()
	accountID := ids.AccountID(intent.AccountID)

	attempt, err := pairing.AttemptSubject(accountID, attemptID)
	require.NoError(t, err)

	closed, err := pairing.AccountSubject(accountID)
	require.NoError(t, err)

	decided, err := pairing.IntentSubject(accountID, ids.IntentID(intent.IntentID))
	require.NoError(t, err)

	cases := map[string]struct {
		control pairing.Control
		subject pairing.AnswerSubject
	}{
		"an account manifest": {
			control: pairing.Control{Class: pairing.ControlAccountManifest, AccountID: accountID, AttemptID: attemptID},
			subject: attempt,
		},
		"an account closure": {
			control: pairing.Control{Class: pairing.ControlAccountClosed, AccountID: accountID},
			subject: closed,
		},
		"a signing attempt": {
			control: pairing.Control{
				Class: pairing.ControlSigningAttempt, Canonical: intent.Canonical(), AttemptID: attemptID,
			},
			subject: attempt,
		},
		"a decision request": {
			control: pairing.Control{Class: pairing.ControlTransactionDecision, Canonical: intent.Canonical()},
			subject: decided,
		},
	}

	for name, tc := range cases {
		frame := CheckFailedAnswer(tc.control)
		require.NotNil(t, frame, name)
		require.Equal(t, pairing.Refused(pairing.RefusalReasonCheckFailed), frame.Answer.Verdict, name)
		require.Equal(t, tc.subject, frame.Answer.Subject, name)
		require.False(t, frame.Answer.FromBytesAlone, name)
	}

	for name, control := range map[string]pairing.Control{
		"a signing attempt whose intent does not decode": {
			Class: pairing.ControlSigningAttempt, Canonical: []byte("not an intent"), AttemptID: attemptID,
		},
		"a manifest naming no account":   {Class: pairing.ControlAccountManifest, AttemptID: attemptID},
		"a vault lineage, kept as class": {Class: pairing.ControlVaultLineage},
	} {
		require.Nil(t, CheckFailedAnswer(control), name)
	}
}
