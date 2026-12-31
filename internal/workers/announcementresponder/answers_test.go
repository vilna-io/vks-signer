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

// Every terminal attempt state earns exactly one verdict from the tables: a
// failed attempt the verdict of its failure, every other terminal state its
// own row. A state added to the set without a row here would be answered by
// the fallback rather than by a decision.
func TestEveryTerminalAttemptStateHasOneVerdict(t *testing.T) {
	t.Parallel()

	for _, state := range account.AttemptStateValues() {
		_, own := attemptStateVerdicts[state]

		switch {
		case !state.Terminal(), state == account.AttemptStateSucceeded:
			require.False(t, own, "%s has a verdict, but a run that is live or succeeded is not refused", state)
		case state == account.AttemptStateFailed:
			require.False(t, own, "a failed attempt is answered by its failure, not by its state")
		default:
			require.True(t, own, "terminal state %s has no verdict", state)
		}
	}

	require.Len(t, attemptStateVerdicts, 2, "a verdict names a state the set does not declare")
}

// Every recorded failure earns exactly one verdict, and only leaving the
// vault version says so: every other failure is a run that ended without a
// result.
func TestEveryAttemptFailureHasOneVerdict(t *testing.T) {
	t.Parallel()

	require.Len(t, attemptFailureVerdicts, len(account.AttemptFailureValues()))

	for _, failure := range account.AttemptFailureValues() {
		verdict, known := attemptFailureVerdicts[failure]
		require.True(t, known, "failure %s has no verdict", failure)
		require.NoError(t, verdict.Validate())

		want := pairing.Refused(pairing.RefusalReasonAttemptFailed)
		if failure == account.AttemptFailureVersionLeft {
			want = pairing.Refused(pairing.RefusalReasonVersionLeft)
		}

		require.Equal(t, want, verdict, "failure %s", failure)

		row := &account.Attempt{State: account.AttemptStateFailed, ErrorCode: null.From(failure.String())}
		require.Equal(t, want, attemptVerdict(row), "a failed row of %s is answered otherwise", failure)
	}

	unreadable := &account.Attempt{State: account.AttemptStateFailed, ErrorCode: null.From("UNREADABLE")}
	require.Equal(t, pairing.Refused(pairing.RefusalReasonAttemptFailed), attemptVerdict(unreadable),
		"a failure the node cannot read is still a run that ended without a result")
}

// Every refusal of an intent earns a verdict, and only a check the intent's
// own bytes fail is check_failed: that answer is the one the transport
// remembers for the same bytes.
func TestEveryIntentRefusalHasOneVerdict(t *testing.T) {
	t.Parallel()

	for refusal := intentInvalid; refusal <= intentSignerExpired; refusal++ {
		verdict, known := intentVerdicts[refusal]
		require.True(t, known, "intent refusal %d has no verdict", refusal)
		require.NoError(t, verdict.Validate())
	}

	require.Len(t, intentVerdicts, int(intentSignerExpired)+1)
	require.Equal(t, pairing.Refused(pairing.RefusalReasonNotParticipant), intentVerdicts[intentUnknownState],
		"a refusal resting on the node's own state was answered as a fault of the bytes")
}

// The answer frame is built from a complete subject or not at all: a subject
// the node could not decode far enough to name is dropped, never sent naming
// half of one. A stored statement answers only a certificate.
func TestAnAnswerFrameNamesACompleteSubjectOrNothing(t *testing.T) {
	t.Parallel()

	accountID, attemptID := ids.AccountID(uuid.New()), ids.AttemptID(uuid.New())

	subject, err := pairing.AttemptSubject(accountID, attemptID)
	require.NoError(t, err)

	frame := answerFrame(subject, pairing.Refused(pairing.RefusalReasonCheckFailed))
	require.NotNil(t, frame)
	require.Equal(t, pairing.SignerFrameAnswer, frame.Kind)
	require.Equal(t, subject, frame.Answer.Subject)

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

// A control conflicting with the one queued under its key is refused
// check_failed about the session the ARRIVING frame names: its own attempt and
// the account its own artifact names. A frame whose artifact names no account
// is dropped.
func TestAConflictingControlIsRefusedAboutTheSubjectItNames(t *testing.T) {
	t.Parallel()

	attemptID := ids.AttemptID(uuid.New())
	intent := faketransaction.Intent()

	cases := map[string]struct {
		control   pairing.Control
		accountID ids.AccountID
	}{
		"an account manifest": {
			control: pairing.Control{
				Class:     pairing.ControlAccountManifest,
				AccountID: ids.AccountID(intent.AccountID),
				AttemptID: attemptID,
			},
			accountID: ids.AccountID(intent.AccountID),
		},
		"a signing attempt": {
			control: pairing.Control{
				Class:     pairing.ControlSigningAttempt,
				Canonical: intent.Canonical(),
				AttemptID: attemptID,
			},
			accountID: ids.AccountID(intent.AccountID),
		},
	}

	for name, tc := range cases {
		frame := ConflictAnswer(tc.control)
		require.NotNil(t, frame, name)
		require.Equal(t, pairing.Refused(pairing.RefusalReasonCheckFailed), frame.Answer.Verdict, name)
		require.Equal(t, tc.accountID, frame.Answer.Subject.AccountID, name)
		require.Equal(t, attemptID, frame.Answer.Subject.AttemptID, name)
	}

	require.Nil(t, ConflictAnswer(pairing.Control{
		Class: pairing.ControlSigningAttempt, Canonical: []byte("not an intent"), AttemptID: attemptID,
	}), "a conflict naming no account was answered")
}
