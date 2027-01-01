//nolint:testpackage // holds the unexported answer tables to the closed sets they map.
package announcementresponder

import (
	"errors"
	"fmt"
	"testing"

	"github.com/gokern/null"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/artifact"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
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

	require.Equal(t, frameKeyGeneration, frameOf(&account.Attempt{Kind: account.AttemptKindDKG}))
	require.Equal(t, frameChange, frameOf(&account.Attempt{Kind: account.AttemptKindChange, KeyEpoch: 2}))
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
		intentQuorumOrder:   checkFailed,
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

	stored := pairing.SignedArtifact{
		Canonical:         make([]byte, pairing.StoredCanonicalBytes),
		IdentitySignature: make([]byte, pairing.StoredSignatureBytes),
	}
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

// allVaultOutcomes is every outcome the later-version path can name: each
// handling, a refused one under every rule, and a dropped one for every drop
// reason, with and without a stored decision.
func allVaultOutcomes() []vault.Handled {
	var outcomes []vault.Handled

	stored := &vault.StoredAcceptance{}

	for _, handling := range vault.HandlingValues() {
		//nolint:exhaustive // the default arm is every handling with no refinement.
		switch handling {
		case vault.HandlingRefused:
			for _, reason := range vault.ReasonValues() {
				outcomes = append(outcomes, vault.Handled{Handling: handling, Reason: reason})
			}
		case vault.HandlingDropped:
			for _, drop := range vault.DropReasonValues() {
				outcomes = append(outcomes, vault.DroppedFor(drop))
			}
		default:
			outcomes = append(outcomes, vault.HandledAs(handling), vault.Handled{Handling: handling, Answer: stored})
		}
	}

	return outcomes
}

// Every outcome of the later-version path has exactly one reply: a handling
// has a row unless its rule or drop reason refines it, and every rule and
// drop reason has one. On every frame kind the reply gives only a verdict the
// frame's row of the contract's table lists, an invitation is never left
// unanswered, and only an invitation or a client's stop is answered with a
// decision.
func TestEveryHandlingHasOneAnswer(t *testing.T) {
	t.Parallel()

	for _, handling := range vault.HandlingValues() {
		_, own := vaultHandlingReplies[handling]
		refined := handling == vault.HandlingRefused || handling == vault.HandlingDropped
		require.NotEqual(t, refined, own, "handling %s: a row and a refinement, or neither", handling)
	}

	require.Len(t, vaultHandlingReplies, len(vault.HandlingValues())-2,
		"a row names a handling the set does not declare")
	require.Len(t, vaultReasonReplies, len(vault.ReasonValues()))
	require.Len(t, vaultDropReplies, len(vault.DropReasonValues()))

	for _, reason := range vault.ReasonValues() {
		_, known := vaultReasonReplies[reason]
		require.True(t, known, "rule %s has no reply", reason)
	}

	for _, drop := range vault.DropReasonValues() {
		_, known := vaultDropReplies[drop]
		require.True(t, known, "drop reason %s has no reply", drop)
	}

	// The rows of the contract's table, written out here and not read from
	// the code: the invitation, and the revision notice and lineage, whose
	// row a client's stop shares.
	everyVaultReason := []pairing.Verdict{
		pairing.NotYet(pairing.NotYetReasonVersionUndecided),
		pairing.NotYet(pairing.NotYetReasonVaultVersionBehind),
		pairing.Refused(pairing.RefusalReasonNotParticipant),
		pairing.Refused(pairing.RefusalReasonCheckFailed),
		pairing.Refused(pairing.RefusalReasonVersionLeft),
	}
	contractRows := map[vaultFrame][]pairing.Verdict{
		frameInvitation: everyVaultReason,
		frameClientStop: everyVaultReason,
		frameRevision:   everyVaultReason,
	}

	require.Len(t, vaultFrameReasons, len(contractRows), "a frame kind has no row")

	for frame, row := range contractRows {
		require.ElementsMatch(t, row, vaultFrameReasons[frame], "frame %d lists other reasons than its row", frame)
	}

	for frame, row := range contractRows {
		for _, handled := range allVaultOutcomes() {
			reply := vaultReplyFor(handled, frame)
			name := fmt.Sprintf("%s/%s/%s on frame %d", handled.Handling, handled.Reason, handled.Drop, frame)

			switch reply.kind {
			case replyVerdict:
				require.NoError(t, reply.verdict.Validate(), name)
				require.Contains(t, row, reply.verdict, name)
			case replyDecision:
				require.NotEqual(t, frameRevision, frame, name)
			case replyNone:
				require.NotEqual(t, frameInvitation, frame, "%s: an invitation was left unanswered", name)
			case replyOverload:
			default:
				t.Fatalf("%s: reply kind %d", name, reply.kind)
			}
		}
	}
}

// The verdicts the outcomes of a vault frame earn, by class, on the frame
// whose row lists them.
func TestAVaultOutcomeEarnsItsVerdict(t *testing.T) {
	t.Parallel()

	undecided := vaultUndecided
	refused := func(reason vault.Reason) vault.Handled {
		return vault.Handled{Handling: vault.HandlingRefused, Reason: reason}
	}
	rejected := vault.Handled{Handling: vault.HandlingRejectedByNode, Answer: &vault.StoredAcceptance{}}
	requested := vault.Handled{Handling: vault.HandlingLineageRequested, Reason: vault.ReasonNotNext}
	cases := []struct {
		handled vault.Handled
		frame   vaultFrame
		want    vaultReply
	}{
		{vault.HandledAs(vault.HandlingStoredPending), frameInvitation, undecided},
		{vault.HandledAs(vault.HandlingAnsweredStored), frameInvitation, vaultDecision},
		{vault.Handled{Handling: vault.HandlingDeferred, Reason: vault.ReasonSiblingLive}, frameInvitation, undecided},
		{requested, frameInvitation, vaultBehind},
		{vault.HandledAs(vault.HandlingLineageHeld), frameRevision, vaultSilent},
		{vault.HandledAs(vault.HandlingStoredPending), frameRevision, undecided},
		{vault.HandledAs(vault.HandlingRemovalOfferStored), frameRevision, undecided},
		{refused(vault.ReasonSiblingLive), frameRevision, vaultSilent},
		{refused(vault.ReasonDeadlinePassed), frameClientStop, vaultSilent},
		{vault.HandledAs(vault.HandlingNoRoom), frameRevision, vaultSilent},
		{vault.HandledAs(vault.HandlingNoRoom), frameClientStop, vaultSilent},
		{vault.DroppedFor(vault.DropReasonOfferAhead), frameRevision, vaultBehind},
		{vault.DroppedFor(vault.DropReasonNotOffered), frameRevision, vaultCheckFailed},
		{refused(vault.ReasonOwnSeatLost), frameRevision, vaultNotMember},
		{refused(vault.ReasonForkBelow), frameRevision, vaultLeft},
		{vault.DroppedFor(vault.DropReasonLineageNotHeld), frameInvitation, vaultBehind},
		{refused(vault.ReasonOwnSeatLost), frameInvitation, vaultNotMember},
		{vault.DroppedFor(vault.DropReasonNoVault), frameInvitation, vaultNotMember},
		{refused(vault.ReasonOwnKeysChanged), frameInvitation, vaultCheckFailed},
		{refused(vault.ReasonForkBelow), frameInvitation, vaultLeft},
		{refused(vault.ReasonMembershipReplaced), frameInvitation, vaultLeft},
		{vault.HandledAs(vault.HandlingNoRoom), frameInvitation, vaultCheckFailed},
		{vault.DroppedFor(vault.DropReasonVersionStored), frameInvitation, vaultCheckFailed},
		{refused("a rule this build does not name"), frameInvitation, vaultCheckFailed},
		{vault.DroppedFor(vault.DropReasonUnproven), frameRevision, vaultCheckFailed},
		{vault.DroppedFor(vault.DropReasonUnverified), frameRevision, vaultCheckFailed},
		{vault.DroppedFor(vault.DropReasonHeldLineageBusy), frameRevision, vaultOverload},
		{vault.DroppedFor(vault.DropReasonNoVault), frameRevision, vaultNotMember},
		{refused(vault.ReasonMembershipReplaced), frameRevision, vaultLeft},
		{refused(vault.ReasonMembershipReplaced), frameClientStop, vaultLeft},
		{vault.DroppedFor(vault.DropReasonLiveAcceptance), frameRevision, vaultSilent},
		{vault.HandledAs(vault.HandlingNoticeApplied), frameRevision, vaultSilent},
		{refused(vault.ReasonNotPending), frameClientStop, vaultSilent},
		{vault.HandledAs(vault.HandlingAnsweredStored), frameClientStop, vaultSilent},
		{rejected, frameClientStop, vaultDecision},
		{rejected, frameRevision, vaultSilent},
	}

	for _, tc := range cases {
		require.Equal(t, tc.want, vaultReplyFor(tc.handled, tc.frame),
			"%s/%s/%s on frame %d", tc.handled.Handling, tc.handled.Reason, tc.handled.Drop, tc.frame)
	}
}

// Every refusal of a vault's first version earns its verdict, and a cause
// that is no refusal earns none.
func TestEveryFirstVersionRefusalHasOneVerdict(t *testing.T) {
	t.Parallel()

	checkFailed := pairing.Refused(pairing.RefusalReasonCheckFailed)
	for cause, want := range map[error]pairing.Verdict{
		errorz.VaultNotParticipant:    pairing.Refused(pairing.RefusalReasonNotParticipant),
		errorz.VaultImmutableMismatch: checkFailed,
		errorz.VaultManifestInvalid:   checkFailed,
		errorz.VaultAccessRuleInvalid: checkFailed,
		errorz.VaultExpired:           checkFailed,
	} {
		verdict, refused := firstVersionVerdict(errors.Join(cause, errors.New("detail")))
		require.True(t, refused, "%v", cause)
		require.Equal(t, want, verdict, "%v", cause)
	}

	_, refused := firstVersionVerdict(errors.New("the database is away"))
	require.False(t, refused, "a storage failure was answered as a refusal")
}

// Every lack of state earns exactly one verdict, and each is a reason the
// contract's table lists for a frame it is given about.
func TestEveryLackOfStateHasOneVerdict(t *testing.T) {
	t.Parallel()

	want := map[heldState]pairing.Verdict{
		heldUnknownVault:     pairing.Refused(pairing.RefusalReasonNotParticipant),
		heldVersionBehind:    pairing.NotYet(pairing.NotYetReasonVaultVersionBehind),
		heldVersionUndecided: pairing.NotYet(pairing.NotYetReasonVersionUndecided),
		heldNoSeat:           pairing.Refused(pairing.RefusalReasonNotParticipant),
		heldStateBehind:      pairing.NotYet(pairing.NotYetReasonAccountStateBehind),
		heldNoShare:          pairing.Refused(pairing.RefusalReasonNoShare),
	}

	require.Equal(t, want, heldStateVerdicts)
}

// An epoch holds the share a self-test runs with once its key generation
// attested it, until it is retired; before that the state is behind, and an
// epoch that failed or lost its share has none.
func TestEveryEpochStateSaysWhetherASelfTestHasItsShare(t *testing.T) {
	t.Parallel()

	for _, state := range account.EpochStateValues() {
		lack, held := selfTestShare(state)

		switch state {
		case account.EpochStateAttested, account.EpochStateSelfTested, account.EpochStateActive:
			require.True(t, held, "%s", state)
		case account.EpochStatePreparing, account.EpochStateMaterialPending:
			require.False(t, held, "%s", state)
			require.Equal(t, heldStateBehind, lack, "%s", state)
		case account.EpochStateRetired, account.EpochStateFailed, account.EpochStateQuarantined:
			require.False(t, held, "%s", state)
			require.Equal(t, heldNoShare, lack, "%s", state)
		default:
			t.Fatalf("epoch state %s has no case here", state)
		}
	}
}

// Every reason a change manifest is refused for earns exactly one verdict, and
// each is one the row of an account manifest above key epoch zero lists.
func TestEveryChangeReasonHasOneVerdict(t *testing.T) {
	t.Parallel()

	// The row of the contract's table, written out here and not read from
	// the code.
	contractRow := []pairing.Verdict{
		pairing.NotYet(pairing.NotYetReasonVaultVersionBehind),
		pairing.NotYet(pairing.NotYetReasonAccountStateBehind),
		pairing.NotYet(pairing.NotYetReasonWindowLimit),
		pairing.Refused(pairing.RefusalReasonNotParticipant),
		pairing.Refused(pairing.RefusalReasonNoShare),
		pairing.Refused(pairing.RefusalReasonAccountLimit),
		pairing.Refused(pairing.RefusalReasonCheckFailed),
		pairing.Refused(pairing.RefusalReasonVersionLeft),
		pairing.Refused(pairing.RefusalReasonAttemptFailed),
	}

	checkFailed := pairing.Refused(pairing.RefusalReasonCheckFailed)
	want := map[transfer.Reason]pairing.Verdict{
		transfer.ReasonFrameMismatch:      checkFailed,
		transfer.ReasonQuorumNotAscending: checkFailed,
		transfer.ReasonManifestInvalid:    checkFailed,
		transfer.ReasonSuiteUnsupported:   checkFailed,
		transfer.ReasonAttemptReused:      checkFailed,
		transfer.ReasonExpired:            pairing.Refused(pairing.RefusalReasonAttemptFailed),
		transfer.ReasonVersionNotYet:      pairing.NotYet(pairing.NotYetReasonVaultVersionBehind),
		transfer.ReasonVersionLeft:        pairing.Refused(pairing.RefusalReasonVersionLeft),
		transfer.ReasonVersionOffChain:    checkFailed,
		transfer.ReasonNoSeat:             pairing.Refused(pairing.RefusalReasonNotParticipant),
		transfer.ReasonBaseNotYet:         pairing.NotYet(pairing.NotYetReasonAccountStateBehind),
		transfer.ReasonBaseMoved:          checkFailed,
		transfer.ReasonAccountChanged:     checkFailed,
		transfer.ReasonVersionNotLater:    checkFailed,
		transfer.ReasonQuorumInvalid:      checkFailed,
		transfer.ReasonNoShare:            pairing.Refused(pairing.RefusalReasonNoShare),
		transfer.ReasonProofInvalid:       checkFailed,
		transfer.ReasonEpochRefused:       checkFailed,
		transfer.ReasonRunLimit:           pairing.NotYet(pairing.NotYetReasonWindowLimit),
		transfer.ReasonOverLimit:          pairing.Refused(pairing.RefusalReasonAccountLimit),
	}

	require.Len(t, want, len(transfer.ReasonValues()), "a reason has no case here")
	require.Equal(t, want, transferVerdicts)

	subject, err := pairing.AttemptSubject(ids.AccountID(uuid.New()), ids.AttemptID(uuid.New()))
	require.NoError(t, err)

	about := announcement{Control: pairing.Control{Class: pairing.ControlAccountManifest}, subject: subject}

	for _, reason := range transfer.ReasonValues() {
		verdict := want[reason]
		require.NoError(t, verdict.Validate(), "reason %s", reason)
		require.Contains(t, contractRow, verdict, "reason %s earns a verdict its row does not list", reason)

		decision := transfer.ChangeDecision{Outcome: transfer.OutcomeRefused, Role: "", Reason: reason}
		frame, err := refuseChange(decision, "a test", about)
		require.NoError(t, err, "reason %s", reason)
		require.NotNil(t, frame, "reason %s", reason)
		require.Equal(t, subject, frame.Answer.Subject, "reason %s", reason)
		require.Equal(t, verdict, frame.Answer.Verdict, "reason %s", reason)
		require.False(t, frame.Answer.FromBytesAlone, "reason %s", reason)
	}
}

// Only a refusal of a change is answered from the table: an admission, a
// repeat, a decision that asks for the proofs to be verified, a refusal of a
// reason the table does not name and an outcome this build does not name
// build no answer and are reported as the caller's defect.
func TestAChangeThatIsNoRefusalBuildsNoAnswer(t *testing.T) {
	t.Parallel()

	subject, err := pairing.AttemptSubject(ids.AccountID(uuid.New()), ids.AttemptID(uuid.New()))
	require.NoError(t, err)

	about := announcement{Control: pairing.Control{Class: pairing.ControlAccountManifest}, subject: subject}

	for name, decision := range map[string]transfer.ChangeDecision{
		"an admission":           {Outcome: transfer.OutcomeAdmitted, Role: transfer.RoleStays, Reason: ""},
		"a repeat":               {Outcome: transfer.OutcomeRepeat, Role: "", Reason: ""},
		"an ask for the proofs":  {Outcome: transfer.OutcomeVerifyProofs, Role: "", Reason: ""},
		"a refusal of no reason": {Outcome: transfer.OutcomeRefused, Role: "", Reason: ""},
		"an unnamed outcome":     {Outcome: "", Role: "", Reason: transfer.ReasonNoSeat},
	} {
		frame, err := refuseChange(decision, "a test", about)
		require.ErrorIs(t, err, errorz.BackendFailure, name)
		require.Nil(t, frame, name)
	}

	require.Len(t, transfer.OutcomeValues(), 4, "an outcome has no case here")
}

// Every reason a self-test of a change is refused for earns exactly one
// verdict, and each is one the row of an activation request lists; a reason
// the table does not name builds no answer and is the caller's defect.
func TestEverySelfTestReasonHasOneVerdict(t *testing.T) {
	t.Parallel()

	// The row of the contract's table, written out here and not read from
	// the code.
	contractRow := []pairing.Verdict{
		pairing.NotYet(pairing.NotYetReasonAccountStateBehind),
		pairing.NotYet(pairing.NotYetReasonWindowLimit),
		pairing.Refused(pairing.RefusalReasonNotParticipant),
		pairing.Refused(pairing.RefusalReasonNoShare),
		pairing.Refused(pairing.RefusalReasonCheckFailed),
		pairing.Refused(pairing.RefusalReasonVersionLeft),
		pairing.Refused(pairing.RefusalReasonAttemptFailed),
	}

	checkFailed := pairing.Refused(pairing.RefusalReasonCheckFailed)
	want := map[transfer.SelfTestReason]pairing.Verdict{
		transfer.SelfTestReasonDeadlineMissing:    checkFailed,
		transfer.SelfTestReasonQuorumNotAscending: checkFailed,
		transfer.SelfTestReasonChallengeInvalid:   checkFailed,
		transfer.SelfTestReasonAttemptReused:      checkFailed,
		transfer.SelfTestReasonRunNotYet:          pairing.NotYet(pairing.NotYetReasonAccountStateBehind),
		transfer.SelfTestReasonNoShare:            pairing.Refused(pairing.RefusalReasonNoShare),
		transfer.SelfTestReasonVersionLeft:        pairing.Refused(pairing.RefusalReasonVersionLeft),
		transfer.SelfTestReasonNoSeat:             pairing.Refused(pairing.RefusalReasonNotParticipant),
		transfer.SelfTestReasonQuorumInvalid:      checkFailed,
		transfer.SelfTestReasonQuorumUsed:         checkFailed,
		transfer.SelfTestReasonExpired:            pairing.Refused(pairing.RefusalReasonAttemptFailed),
		transfer.SelfTestReasonSelfTestLimit:      pairing.NotYet(pairing.NotYetReasonWindowLimit),
	}

	require.Len(t, want, len(transfer.SelfTestReasonValues()), "a reason has no case here")
	require.Equal(t, want, selfTestVerdicts)

	subject, err := pairing.AttemptSubject(ids.AccountID(uuid.New()), ids.AttemptID(uuid.New()))
	require.NoError(t, err)

	about := announcement{Control: pairing.Control{Class: pairing.ControlActivationRequest}, subject: subject}

	for _, reason := range transfer.SelfTestReasonValues() {
		verdict := want[reason]
		require.NoError(t, verdict.Validate(), "reason %s", reason)
		require.Contains(t, contractRow, verdict, "reason %s earns a verdict its row does not list", reason)

		frame, err := refuseSelfTest(reason, "a test", about)
		require.NoError(t, err, "reason %s", reason)
		require.Equal(t, subject, frame.Answer.Subject, "reason %s", reason)
		require.Equal(t, verdict, frame.Answer.Verdict, "reason %s", reason)
	}

	frame, err := refuseSelfTest("", "a test", about)
	require.ErrorIs(t, err, errorz.BackendFailure)
	require.Nil(t, frame)
}

// Every reason a draft of a certificate above key epoch zero is refused for
// earns exactly one verdict, and each is one the draft row of an account
// certificate lists; a reason outside the table is the caller's defect.
func TestEveryDraftReasonHasOneVerdict(t *testing.T) {
	t.Parallel()

	// The row of the contract's table, written out here and not read from
	// the code.
	contractRow := []pairing.Verdict{
		pairing.NotYet(pairing.NotYetReasonVaultVersionBehind),
		pairing.NotYet(pairing.NotYetReasonAccountStateBehind),
		pairing.NotYet(pairing.NotYetReasonWindowLimit),
		pairing.Refused(pairing.RefusalReasonNotParticipant),
		pairing.Refused(pairing.RefusalReasonNoShare),
		pairing.Refused(pairing.RefusalReasonCheckFailed),
		pairing.Refused(pairing.RefusalReasonVersionLeft),
	}

	checkFailed := pairing.Refused(pairing.RefusalReasonCheckFailed)
	want := map[transfer.DraftReason]pairing.Verdict{
		transfer.DraftReasonStoredOther:       checkFailed,
		transfer.DraftReasonUnknownVault:      pairing.Refused(pairing.RefusalReasonNotParticipant),
		transfer.DraftReasonVersionNotYet:     pairing.NotYet(pairing.NotYetReasonVaultVersionBehind),
		transfer.DraftReasonVersionOffChain:   checkFailed,
		transfer.DraftReasonVersionLeft:       pairing.Refused(pairing.RefusalReasonVersionLeft),
		transfer.DraftReasonNoSeat:            pairing.Refused(pairing.RefusalReasonNotParticipant),
		transfer.DraftReasonPredecessorNotYet: pairing.NotYet(pairing.NotYetReasonAccountStateBehind),
		transfer.DraftReasonNoShare:           pairing.Refused(pairing.RefusalReasonNoShare),
		transfer.DraftReasonAtFloor:           checkFailed,
		transfer.DraftReasonAcceptanceLimit:   pairing.NotYet(pairing.NotYetReasonWindowLimit),
		transfer.DraftReasonDraftInvalid:      checkFailed,
	}

	require.Len(t, want, len(transfer.DraftReasonValues()), "a reason has no case here")
	require.Equal(t, want, draftVerdicts)

	subject, err := pairing.CertificateSubject(ids.AccountID(uuid.New()), 1, artifact.Hash([]byte("a draft")))
	require.NoError(t, err)

	about := announcement{Control: pairing.Control{Class: pairing.ControlAccountCertificate}, subject: subject}

	for _, reason := range transfer.DraftReasonValues() {
		verdict := want[reason]
		require.NoError(t, verdict.Validate(), "reason %s", reason)
		require.Contains(t, contractRow, verdict, "reason %s earns a verdict its row does not list", reason)

		frame, err := refuseDraft(reason, about)
		require.NoError(t, err, "reason %s", reason)
		require.Equal(t, subject, frame.Answer.Subject, "reason %s", reason)
		require.Equal(t, verdict, frame.Answer.Verdict, "reason %s", reason)
	}

	frame, err := refuseDraft("", about)
	require.ErrorIs(t, err, errorz.BackendFailure)
	require.Nil(t, frame)
}

// Every reason a final certificate is not stored for earns exactly one
// verdict, and each is one the final row of an account certificate lists;
// a reason outside the table is the caller's defect.
func TestEveryFinalReasonHasOneVerdict(t *testing.T) {
	t.Parallel()

	// The row of the contract's table, written out here and not read from
	// the code.
	contractRow := []pairing.Verdict{
		pairing.NotYet(pairing.NotYetReasonVaultVersionBehind),
		pairing.NotYet(pairing.NotYetReasonAccountStateBehind),
		pairing.Refused(pairing.RefusalReasonNotParticipant),
		pairing.Refused(pairing.RefusalReasonNoShare),
		pairing.Refused(pairing.RefusalReasonCheckFailed),
	}

	checkFailed := pairing.Refused(pairing.RefusalReasonCheckFailed)
	want := map[transfer.FinalReason]pairing.Verdict{
		transfer.FinalReasonUnknownVault:      pairing.Refused(pairing.RefusalReasonNotParticipant),
		transfer.FinalReasonVersionNotYet:     pairing.NotYet(pairing.NotYetReasonVaultVersionBehind),
		transfer.FinalReasonVersionOffChain:   checkFailed,
		transfer.FinalReasonAccountElsewhere:  checkFailed,
		transfer.FinalReasonFinalInvalid:      checkFailed,
		transfer.FinalReasonStoredOther:       checkFailed,
		transfer.FinalReasonPredecessorNotYet: pairing.NotYet(pairing.NotYetReasonAccountStateBehind),
		transfer.FinalReasonNoSeat:            pairing.Refused(pairing.RefusalReasonNotParticipant),
		transfer.FinalReasonNoShare:           pairing.Refused(pairing.RefusalReasonNoShare),
		transfer.FinalReasonNotAccepted:       checkFailed,
		transfer.FinalReasonSwitch:            checkFailed,
	}

	require.Len(t, want, len(transfer.FinalReasonValues()), "a reason has no case here")
	require.Equal(t, want, finalVerdicts)

	subject, err := pairing.CertificateSubject(ids.AccountID(uuid.New()), 1, artifact.Hash([]byte("a final")))
	require.NoError(t, err)

	about := announcement{Control: pairing.Control{Class: pairing.ControlAccountCertificate}, subject: subject}

	for _, reason := range transfer.FinalReasonValues() {
		verdict := want[reason]
		require.NoError(t, verdict.Validate(), "reason %s", reason)
		require.Contains(t, contractRow, verdict, "reason %s earns a verdict its row does not list", reason)

		frame, err := refuseFinal(reason, about)
		require.NoError(t, err, "reason %s", reason)
		require.Equal(t, subject, frame.Answer.Subject, "reason %s", reason)
		require.Equal(t, verdict, frame.Answer.Verdict, "reason %s", reason)
	}

	frame, err := refuseFinal("", about)
	require.ErrorIs(t, err, errorz.BackendFailure)
	require.Nil(t, frame)
}
