package announcementresponder

import (
	"errors"
	"slices"
	"sync/atomic"

	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"github.com/rs/zerolog/log"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/transfer"
	"github.com/vilna-io/vks-signer/internal/domain/vault"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// Every verdict this node gives to work the hub delivered reaches the wire
// through answerFrame or storedFrame, in this file: the tables here map the
// services' reasons to verdicts, and the reactions choose the rest where they
// check the frame. An answer names the subject the hub delivered -- taken
// from what the node decoded of that frame, the frame's own fields first --
// and a verdict this node reaches from its own records. Nothing the frame
// claims about how it should be answered is read.
//
// Silence is not built here: a reaction that answers nothing returns no frame.
// It is kept for absence, overload and the cases the relay contract names (a
// run that is pending or running, an envelope of an attempt not admitted, a
// repeated or unknown account closure, a ceremony abort, a signing party that
// is not the result party).

// answerFrame builds the verdict answer about one subject. A subject that is
// not complete -- the frame named nothing this node could decode far enough
// to name -- earns no answer: the frame is dropped and logged within a
// budget, and the hub delivers it again.
func answerFrame(subject pairing.AnswerSubject, verdict pairing.Verdict) *pairing.SignerFrame {
	return buildAnswer(subject, verdict, false)
}

// buildAnswer builds the verdict answer and marks it when its verdict is a
// function of the frame's bytes alone: the one kind of answer a session may
// replay for the same bytes without asking the reaction again.
func buildAnswer(subject pairing.AnswerSubject, verdict pairing.Verdict, fromBytesAlone bool) *pairing.SignerFrame {
	answer, err := pairing.NewAnswer(subject, verdict)
	if err != nil {
		count, speak := within(&incompleteSubjects)
		if speak {
			log.Warn().Err(err).Str("verdict", verdict.String()).Int64("seen_so_far", count).
				Msg("a frame names no subject this node can answer, dropping it")
		}

		return nil
	}

	answer.FromBytesAlone = fromBytesAlone

	//nolint:exhaustruct_v5 // a tagged union: the kind names the one arm that is set.
	return &pairing.SignerFrame{Kind: pairing.SignerFrameAnswer, Answer: answer}
}

// incompleteSubjects counts, for the budget of their log lines, the answers
// dropped because the frame named no complete subject. A hub can send such
// frames as often as it likes.
//
//nolint:gochecknoglobals // a process-wide log budget, like every other of this package.
var incompleteSubjects atomic.Int64

// storedFrame builds the answer that carries this node's signed statement that
// it verified and stored the final certificate the subject names.
func storedFrame(subject pairing.AnswerSubject, stored pairing.SignedArtifact) *pairing.SignerFrame {
	answer, err := pairing.NewStoredAnswer(subject, stored)
	if err != nil {
		log.Error().Err(err).Msg("a stored statement names no certificate subject, dropping it")

		return nil
	}

	//nolint:exhaustruct_v5 // a tagged union: the kind names the one arm that is set.
	return &pairing.SignerFrame{Kind: pairing.SignerFrameAnswer, Answer: answer}
}

// refuse answers an announcement's subject with a refusal for reason. why is
// this node's own words for the operator: it is logged, never sent.
func refuse(reason pairing.RefusalReason, why string, about announcement) *pairing.SignerFrame {
	log.Debug().Str("subject", string(about.subject.Kind)).Str("refused", reason.String()).
		Str("why", why).Msg("refusing the subject of a hub frame")

	return answerFrame(about.subject, pairing.Refused(reason))
}

// attemptFrame names the kind of hub frame an attempt's verdict answers. The
// contract's table lists VERSION_LEFT for some of them only, so the verdict
// of one recorded failure depends on which frame asks.
type attemptFrame int

const (
	// frameKeyGeneration: an account manifest at key epoch zero.
	frameKeyGeneration attemptFrame = iota
	// frameChange: an account manifest above key epoch zero.
	frameChange
	// frameSelfTest: an activation request.
	frameSelfTest
	// frameSigning: a signing attempt request.
	frameSigning
	// frameEnvelope: a relay envelope of the attempt.
	frameEnvelope
)

// versionLeftAnswered is, for each frame kind, whether its row of the
// contract's table lists VERSION_LEFT. Where it does not, a run ended because
// the node left its vault version is a run that ended without a result.
//
//nolint:gochecknoglobals // an immutable table over a closed set.
var versionLeftAnswered = map[attemptFrame]bool{
	frameKeyGeneration: false,
	frameChange:        true,
	frameSelfTest:      true,
	frameSigning:       false,
	frameEnvelope:      false,
}

// attemptKindFrames is the kind of control frame that runs an attempt of
// each kind.
//
//nolint:gochecknoglobals // an immutable table over a closed set.
var attemptKindFrames = map[account.AttemptKind]attemptFrame{
	account.AttemptKindDKG:        frameKeyGeneration,
	account.AttemptKindChange:     frameChange,
	account.AttemptKindActivation: frameSelfTest,
	account.AttemptKindSigning:    frameSigning,
}

// frameOf is the kind of control frame that runs an attempt of the row's
// kind.
func frameOf(attempt *account.Attempt) attemptFrame {
	return attemptKindFrames[attempt.Kind]
}

// attemptStateVerdicts is the verdict each terminal attempt state earns that
// records no failure of its own: the run's deadline passed, or its live state
// was lost. A failed attempt earns the verdict of its failure
// (failureVerdict); pending and running attempts earn none, they are answered
// by their run.
//
//nolint:gochecknoglobals,exhaustive // an immutable table; live, succeeded and failed states have no row here.
var attemptStateVerdicts = map[account.AttemptState]pairing.Verdict{
	account.AttemptStateExpired:         pairing.Refused(pairing.RefusalReasonAttemptFailed),
	account.AttemptStateNativeStateLost: pairing.Refused(pairing.RefusalReasonAttemptFailed),
}

// attemptFailureVerdicts is the verdict each recorded attempt failure earns
// where the frame's row lists every reason. Only a run ended because the node
// left its vault version says so; every other run ended without a result, and
// a new run is needed.
//
//nolint:gochecknoglobals // an immutable table from one closed set to another.
var attemptFailureVerdicts = map[account.AttemptFailure]pairing.Verdict{
	account.AttemptFailureReplaced:          pairing.Refused(pairing.RefusalReasonAttemptFailed),
	account.AttemptFailureSuperseded:        pairing.Refused(pairing.RefusalReasonAttemptFailed),
	account.AttemptFailureVersionLeft:       pairing.Refused(pairing.RefusalReasonVersionLeft),
	account.AttemptFailurePublicKeyMismatch: pairing.Refused(pairing.RefusalReasonAttemptFailed),
	account.AttemptFailureRosterUntrusted:   pairing.Refused(pairing.RefusalReasonAttemptFailed),
	account.AttemptFailureLibraryFailed:     pairing.Refused(pairing.RefusalReasonAttemptFailed),
	account.AttemptFailureDeadlinePassed:    pairing.Refused(pairing.RefusalReasonAttemptFailed),
	account.AttemptFailureNativeStateLost:   pairing.Refused(pairing.RefusalReasonAttemptFailed),
}

// failureVerdict is the verdict one recorded failure earns on a frame of the
// given kind. A code the node cannot read as a failure is still a run that
// ended without a result, and so is VERSION_LEFT on a frame whose row does not
// list it.
func failureVerdict(failure account.AttemptFailure, frame attemptFrame) pairing.Verdict {
	verdict, known := attemptFailureVerdicts[failure]
	if !known || (verdict.Refused == pairing.RefusalReasonVersionLeft && !versionLeftAnswered[frame]) {
		return pairing.Refused(pairing.RefusalReasonAttemptFailed)
	}

	return verdict
}

// attemptVerdict is the verdict a terminal attempt row earns on a frame of the
// given kind, from what the row records and nothing else.
func attemptVerdict(attempt *account.Attempt, frame attemptFrame) pairing.Verdict {
	if attempt.State == account.AttemptStateFailed {
		return failureVerdict(account.AttemptFailure(attempt.ErrorCode.Val), frame)
	}

	verdict, known := attemptStateVerdicts[attempt.State]
	if !known {
		return pairing.Refused(pairing.RefusalReasonAttemptFailed)
	}

	return verdict
}

// intentVerdicts is the verdict each refusal of a transaction intent, or of a
// signing attempt of one, earns. A refusal that rests on the node's own state,
// which can still move, says the node does not take part in the subject yet;
// every other is a check the subject failed, or a run that ended. Only
// intentMalformed is a function of the frame's bytes alone, and only its
// answer is marked to be replayed for the same bytes (intentFromBytesAlone).
//
//nolint:gochecknoglobals // an immutable table from the node's refusals to the contract's.
var intentVerdicts = map[intentRefusal]pairing.Verdict{
	intentMalformed:     pairing.Refused(pairing.RefusalReasonCheckFailed),
	intentInvalid:       pairing.Refused(pairing.RefusalReasonCheckFailed),
	intentConflicting:   pairing.Refused(pairing.RefusalReasonCheckFailed),
	intentOutOfWindow:   pairing.Refused(pairing.RefusalReasonCheckFailed),
	intentUnknownState:  pairing.Refused(pairing.RefusalReasonNotParticipant),
	intentNotApproved:   pairing.Refused(pairing.RefusalReasonCheckFailed),
	intentAttemptReused: pairing.Refused(pairing.RefusalReasonCheckFailed),
	intentSignerExpired: pairing.Refused(pairing.RefusalReasonAttemptFailed),
	intentQuorumOrder:   pairing.Refused(pairing.RefusalReasonCheckFailed),
}

// intentFromBytesAlone is the one intent refusal a repeat of the same bytes
// always earns again, whatever this node holds: the intent fails its own
// validation.
const intentFromBytesAlone = intentMalformed

// intentRefusal names why the node refused a transaction intent or a signing
// attempt of one.
type intentRefusal int

const (
	// intentMalformed: the intent decoded and fails its own validation.
	intentMalformed intentRefusal = iota
	// intentInvalid: the intent is invalid for the account it names, or its
	// family refuses it, or it names a network outside the account's own.
	intentInvalid
	// intentConflicting: the intent id was received before with other bytes,
	// or the attempt names other axes than the stored intent.
	intentConflicting
	// intentOutOfWindow: the intent's own window has closed.
	intentOutOfWindow
	// intentUnknownState: the node does not hold the account, or does not
	// hold it active under the intent's manifest and key epoch.
	intentUnknownState
	// intentNotApproved: the node's managers approved no signature, or the
	// stored approval does not verify.
	intentNotApproved
	// intentAttemptReused: the attempt id was adopted for other input, or the
	// transaction's attempt cannot be replaced by a new one.
	intentAttemptReused
	// intentSignerExpired: the window of the transaction a signing attempt
	// signs has closed.
	intentSignerExpired
	// intentQuorumOrder: the signing quorum is not strictly ascending by
	// signer id bytes.
	intentQuorumOrder
)

// transferVerdicts is the verdict each reason a change manifest is refused
// for earns, every one a reason the row of an account manifest above key
// epoch zero lists. A version the node does not hold as final yet, a base
// certificate it does not hold yet and a spent run count rest on the node's
// own state, which can still move: the node does not take part yet. A
// version that gives the node no seat, a share it stays without, the
// account limit, a version it left and an attempt whose window closed are
// the row's own reasons; every other rule is a check the manifest failed.
//
//nolint:gochecknoglobals // an immutable table from one closed set to another.
var transferVerdicts = map[transfer.Reason]pairing.Verdict{
	transfer.ReasonFrameMismatch:      pairing.Refused(pairing.RefusalReasonCheckFailed),
	transfer.ReasonQuorumNotAscending: pairing.Refused(pairing.RefusalReasonCheckFailed),
	transfer.ReasonManifestInvalid:    pairing.Refused(pairing.RefusalReasonCheckFailed),
	transfer.ReasonSuiteUnsupported:   pairing.Refused(pairing.RefusalReasonCheckFailed),
	transfer.ReasonAttemptReused:      pairing.Refused(pairing.RefusalReasonCheckFailed),
	transfer.ReasonExpired:            pairing.Refused(pairing.RefusalReasonAttemptFailed),
	transfer.ReasonVersionNotYet:      pairing.NotYet(pairing.NotYetReasonVaultVersionBehind),
	transfer.ReasonVersionLeft:        pairing.Refused(pairing.RefusalReasonVersionLeft),
	transfer.ReasonVersionOffChain:    pairing.Refused(pairing.RefusalReasonCheckFailed),
	transfer.ReasonNoSeat:             pairing.Refused(pairing.RefusalReasonNotParticipant),
	transfer.ReasonBaseNotYet:         pairing.NotYet(pairing.NotYetReasonAccountStateBehind),
	transfer.ReasonBaseMoved:          pairing.Refused(pairing.RefusalReasonCheckFailed),
	transfer.ReasonAccountChanged:     pairing.Refused(pairing.RefusalReasonCheckFailed),
	transfer.ReasonVersionNotLater:    pairing.Refused(pairing.RefusalReasonCheckFailed),
	transfer.ReasonQuorumInvalid:      pairing.Refused(pairing.RefusalReasonCheckFailed),
	transfer.ReasonNoShare:            pairing.Refused(pairing.RefusalReasonNoShare),
	transfer.ReasonProofInvalid:       pairing.Refused(pairing.RefusalReasonCheckFailed),
	transfer.ReasonEpochRefused:       pairing.Refused(pairing.RefusalReasonCheckFailed),
	transfer.ReasonRunLimit:           pairing.NotYet(pairing.NotYetReasonWindowLimit),
	transfer.ReasonOverLimit:          pairing.Refused(pairing.RefusalReasonAccountLimit),
}

// refuseChange answers a change manifest's subject with the verdict its
// refusal earns. Only a refusal is answered here: an admitted change is
// answered by its run, a repeat from the run it repeats, and a decision that
// asks for the frame's proofs to be verified is judged again once they are,
// so none of them is a verdict, and asking for one is the caller's defect,
// returned as such. A reason this table does not name is the same defect.
// why is this node's own words for the operator: it is logged, never sent.
func refuseChange(decision transfer.ChangeDecision, why string, about announcement) (*pairing.SignerFrame, error) {
	switch decision.Outcome {
	case transfer.OutcomeRefused:
		verdict, known := transferVerdicts[decision.Reason]
		if !known {
			return nil, werr.Wrapf(errorz.BackendFailure, "a change refused for %q, a reason with no verdict",
				decision.Reason)
		}

		log.Debug().Str("subject", string(about.subject.Kind)).Str("verdict", verdict.String()).
			Str("reason", decision.Reason.String()).Str("why", why).Msg("refusing the subject of a hub frame")

		return answerFrame(about.subject, verdict), nil
	case transfer.OutcomeAdmitted, transfer.OutcomeRepeat, transfer.OutcomeVerifyProofs:
		return nil, werr.Wrapf(errorz.BackendFailure, "a change judged %s is no refusal to answer", decision.Outcome)
	default:
		return nil, werr.Wrapf(errorz.BackendFailure, "a change judged %q, an outcome this build does not name",
			decision.Outcome)
	}
}

// selfTestVerdicts is the verdict each reason a self-test of a change is
// refused for earns, every one a reason the row of an activation request
// lists. A change run the node has not finished yet and a spent self-test
// count rest on the node's own state, which can still move: the node does not
// take part yet. A share it does not hold, a version it left, a version that
// gives it no seat and a deadline that passed are the row's own reasons;
// every other rule is a check the request failed.
//
//nolint:gochecknoglobals // an immutable table from one closed set to another.
var selfTestVerdicts = map[transfer.SelfTestReason]pairing.Verdict{
	transfer.SelfTestReasonDeadlineMissing:    pairing.Refused(pairing.RefusalReasonCheckFailed),
	transfer.SelfTestReasonQuorumNotAscending: pairing.Refused(pairing.RefusalReasonCheckFailed),
	transfer.SelfTestReasonChallengeInvalid:   pairing.Refused(pairing.RefusalReasonCheckFailed),
	transfer.SelfTestReasonAttemptReused:      pairing.Refused(pairing.RefusalReasonCheckFailed),
	transfer.SelfTestReasonRunNotYet:          pairing.NotYet(pairing.NotYetReasonAccountStateBehind),
	transfer.SelfTestReasonNoShare:            pairing.Refused(pairing.RefusalReasonNoShare),
	transfer.SelfTestReasonVersionLeft:        pairing.Refused(pairing.RefusalReasonVersionLeft),
	transfer.SelfTestReasonNoSeat:             pairing.Refused(pairing.RefusalReasonNotParticipant),
	transfer.SelfTestReasonQuorumInvalid:      pairing.Refused(pairing.RefusalReasonCheckFailed),
	transfer.SelfTestReasonQuorumUsed:         pairing.Refused(pairing.RefusalReasonCheckFailed),
	transfer.SelfTestReasonExpired:            pairing.Refused(pairing.RefusalReasonAttemptFailed),
	transfer.SelfTestReasonSelfTestLimit:      pairing.NotYet(pairing.NotYetReasonWindowLimit),
}

// refuseSelfTest answers a self-test request's subject with the verdict its
// refusal earns. A reason this table does not name is the caller's defect,
// returned as such. why is this node's own words for the operator: it is
// logged, never sent.
func refuseSelfTest(reason transfer.SelfTestReason, why string, about announcement) (*pairing.SignerFrame, error) {
	verdict, known := selfTestVerdicts[reason]
	if !known {
		return nil, werr.Wrapf(errorz.BackendFailure, "a self-test refused for %q, a reason with no verdict", reason)
	}

	log.Debug().Str("subject", string(about.subject.Kind)).Str("verdict", verdict.String()).
		Str("reason", reason.String()).Str("why", why).Msg("refusing the subject of a hub frame")

	return answerFrame(about.subject, verdict), nil
}

// draftVerdicts is the verdict each reason a draft of a certificate above
// key epoch zero is refused for earns, every one a reason the draft row of
// an account certificate lists. A version the node does not hold as final
// yet, a predecessor it does not hold yet and a spent acceptance count rest
// on the node's own state, which can still move: the node does not take part
// yet. A vault it does not know and a version that gives it no seat, a share
// it does not hold and a version it left are the row's own reasons; every
// other rule is a check the draft failed: the core's draft and successor
// checks, the run it names, the own-share comparison, or a row the node
// stores at the draft's key epoch.
//
//nolint:gochecknoglobals // an immutable table from one closed set to another.
var draftVerdicts = map[transfer.DraftReason]pairing.Verdict{
	transfer.DraftReasonStoredOther:       pairing.Refused(pairing.RefusalReasonCheckFailed),
	transfer.DraftReasonUnknownVault:      pairing.Refused(pairing.RefusalReasonNotParticipant),
	transfer.DraftReasonVersionNotYet:     pairing.NotYet(pairing.NotYetReasonVaultVersionBehind),
	transfer.DraftReasonVersionOffChain:   pairing.Refused(pairing.RefusalReasonCheckFailed),
	transfer.DraftReasonVersionLeft:       pairing.Refused(pairing.RefusalReasonVersionLeft),
	transfer.DraftReasonNoSeat:            pairing.Refused(pairing.RefusalReasonNotParticipant),
	transfer.DraftReasonPredecessorNotYet: pairing.NotYet(pairing.NotYetReasonAccountStateBehind),
	transfer.DraftReasonNoShare:           pairing.Refused(pairing.RefusalReasonNoShare),
	transfer.DraftReasonAtFloor:           pairing.Refused(pairing.RefusalReasonCheckFailed),
	transfer.DraftReasonAcceptanceLimit:   pairing.NotYet(pairing.NotYetReasonWindowLimit),
	transfer.DraftReasonDraftInvalid:      pairing.Refused(pairing.RefusalReasonCheckFailed),
}

// refuseDraft answers a draft's certificate subject with the verdict its
// refusal earns. A reason this table does not name is the caller's defect,
// returned as such.
func refuseDraft(reason transfer.DraftReason, about announcement) (*pairing.SignerFrame, error) {
	verdict, known := draftVerdicts[reason]
	if !known {
		return nil, werr.Wrapf(errorz.BackendFailure, "a draft refused for %q, a reason with no verdict", reason)
	}

	log.Debug().Str("subject", string(about.subject.Kind)).Str("verdict", verdict.String()).
		Str("reason", reason.String()).Msg("refusing the subject of a hub frame")

	return answerFrame(about.subject, verdict), nil
}

// finalVerdicts is the verdict each reason a final certificate is not
// stored for earns, every one a reason the final row of an account
// certificate lists. A version the node does not hold as final yet and a
// predecessor it does not hold yet rest on the node's own state, which can
// still move: the node does not take part yet. A vault it does not know and
// a version that gives it no seat are NOT_PARTICIPANT, a share it does not
// hold NO_SHARE; every other reason is a check the final failed: the
// core's, the binding to the node's chain, the node's own records of the
// account, the row it stores at the key epoch, or its own acceptance.
//
//nolint:gochecknoglobals // an immutable table from one closed set to another.
var finalVerdicts = map[transfer.FinalReason]pairing.Verdict{
	transfer.FinalReasonUnknownVault:      pairing.Refused(pairing.RefusalReasonNotParticipant),
	transfer.FinalReasonVersionNotYet:     pairing.NotYet(pairing.NotYetReasonVaultVersionBehind),
	transfer.FinalReasonVersionOffChain:   pairing.Refused(pairing.RefusalReasonCheckFailed),
	transfer.FinalReasonAccountElsewhere:  pairing.Refused(pairing.RefusalReasonCheckFailed),
	transfer.FinalReasonFinalInvalid:      pairing.Refused(pairing.RefusalReasonCheckFailed),
	transfer.FinalReasonStoredOther:       pairing.Refused(pairing.RefusalReasonCheckFailed),
	transfer.FinalReasonPredecessorNotYet: pairing.NotYet(pairing.NotYetReasonAccountStateBehind),
	transfer.FinalReasonNoSeat:            pairing.Refused(pairing.RefusalReasonNotParticipant),
	transfer.FinalReasonNoShare:           pairing.Refused(pairing.RefusalReasonNoShare),
	transfer.FinalReasonNotAccepted:       pairing.Refused(pairing.RefusalReasonCheckFailed),
}

// refuseFinal answers a final's certificate subject with the verdict its
// refusal earns. A reason this table does not name is the caller's defect,
// returned as such.
func refuseFinal(reason transfer.FinalReason, about announcement) (*pairing.SignerFrame, error) {
	verdict, known := finalVerdicts[reason]
	if !known {
		return nil, werr.Wrapf(errorz.BackendFailure, "a final refused for %q, a reason with no verdict", reason)
	}

	log.Debug().Str("subject", string(about.subject.Kind)).Str("verdict", verdict.String()).
		Str("reason", reason.String()).Msg("refusing the subject of a hub frame")

	return answerFrame(about.subject, verdict), nil
}

// heldState names what this node lacks of the state a key generation, a
// self-test, a signing attempt or a certificate of an account needs.
type heldState int

const (
	// heldUnknownVault: the node holds no version of the vault the subject
	// names.
	heldUnknownVault heldState = iota
	// heldVersionBehind: the node does not hold the vault version the subject
	// names as final.
	heldVersionBehind
	// heldVersionUndecided: the node's managers have not decided on the vault
	// version the subject names.
	heldVersionUndecided
	// heldNoSeat: the node holds no seat the subject needs: it never admitted
	// the account, or holds no seat in the vault version.
	heldNoSeat
	// heldStateBehind: the node does not hold the account state the subject
	// needs yet: its key generation has not produced its share, or the
	// subject is at a key epoch above the node's active one.
	heldStateBehind
	// heldNoShare: the node holds no share of the account state the subject
	// needs, and will not: its key generation failed, or the subject is at a
	// key epoch below the node's active one.
	heldNoShare
)

// heldStateVerdicts is the verdict each lack of state earns. Each is given
// only about a frame whose row of the contract's table lists it: a version
// the node does not hold as final about a key generation or a certificate, a
// version its managers have not decided about a key generation, a state the
// node does not hold yet about a self-test or a signing attempt, a share it
// does not hold about a self-test, a signing attempt or a certificate.
//
//nolint:gochecknoglobals // an immutable table from the node's own state to the contract's reasons.
var heldStateVerdicts = map[heldState]pairing.Verdict{
	heldUnknownVault:     pairing.Refused(pairing.RefusalReasonNotParticipant),
	heldVersionBehind:    pairing.NotYet(pairing.NotYetReasonVaultVersionBehind),
	heldVersionUndecided: pairing.NotYet(pairing.NotYetReasonVersionUndecided),
	heldNoSeat:           pairing.Refused(pairing.RefusalReasonNotParticipant),
	heldStateBehind:      pairing.NotYet(pairing.NotYetReasonAccountStateBehind),
	heldNoShare:          pairing.Refused(pairing.RefusalReasonNoShare),
}

// lacking answers a subject with the verdict what the node lacks of its state
// earns. why is this node's own words for the operator: it is logged, never
// sent.
func lacking(state heldState, why string, about announcement) *pairing.SignerFrame {
	verdict := heldStateVerdicts[state]

	log.Debug().Str("subject", string(about.subject.Kind)).Str("verdict", verdict.String()).
		Str("why", why).Msg("answering the subject of a hub frame")

	return answerFrame(about.subject, verdict)
}

// refuseIntent answers an intent's subject with the verdict its refusal earns.
func refuseIntent(refusal intentRefusal, why string, about announcement) *pairing.SignerFrame {
	verdict := intentVerdicts[refusal]

	log.Debug().Str("subject", string(about.subject.Kind)).Str("verdict", verdict.String()).
		Str("why", why).Msg("refusing the subject of a hub frame")

	return buildAnswer(about.subject, verdict, refusal == intentFromBytesAlone)
}

// CheckFailedAnswer is the answer to a control the transport refuses before
// any reaction runs: a frame that breaks the relay schema, or one whose bytes
// differ from the ones already queued under its key. It is check_failed about
// the subject the frame names -- its own fields first, the rest from its own
// artifact. A frame that names no subject this node can decode earns none, and
// nothing is logged here for it: the transport logs the drop.
func CheckFailedAnswer(control pairing.Control) *pairing.SignerFrame {
	subject := frameSubject(control)
	if subject.Kind == "" {
		return nil
	}

	return answerFrame(subject, pairing.Refused(pairing.RefusalReasonCheckFailed))
}

// frameSubject is the subject a control names, read from the frame's own
// fields and, for what the frame leaves to its artifact, from the artifact it
// carries. Nothing here verifies the artifact: it only names what the frame is
// about. An incomplete subject, and the subject of a class that keeps nothing
// once refused (the vault revision classes), is empty.
func frameSubject(control pairing.Control) pairing.AnswerSubject {
	read, named := subjectReaders[control.Class]
	if !named {
		var none pairing.AnswerSubject

		return none
	}

	subject, err := read(control)
	if err != nil {
		var none pairing.AnswerSubject

		return none
	}

	return subject
}

// subjectReaders reads, per control class, the subject a frame of that class
// names.
//
//nolint:gochecknoglobals,exhaustive // an immutable table; the vault revision classes name no subject once refused.
var subjectReaders = map[pairing.ControlClass]func(pairing.Control) (pairing.AnswerSubject, error){
	pairing.ControlAccountManifest: func(control pairing.Control) (pairing.AnswerSubject, error) {
		return pairing.AttemptSubject(control.AccountID, control.AttemptID)
	},
	pairing.ControlAccountClosed: func(control pairing.Control) (pairing.AnswerSubject, error) {
		return pairing.AccountSubject(control.AccountID)
	},
	pairing.ControlActivationRequest: func(control pairing.Control) (pairing.AnswerSubject, error) {
		challenge, err := artifacts.DecodeActivationChallenge(control.Canonical)
		if err != nil {
			return pairing.AnswerSubject{}, werr.Wrap(err)
		}

		return pairing.AttemptSubject(ids.AccountID(challenge.AccountID), control.AttemptID)
	},
	pairing.ControlSigningAttempt: func(control pairing.Control) (pairing.AnswerSubject, error) {
		intent, err := artifacts.DecodeTransactionIntent(control.Canonical)
		if err != nil {
			return pairing.AnswerSubject{}, werr.Wrap(err)
		}

		return pairing.AttemptSubject(ids.AccountID(intent.AccountID), control.AttemptID)
	},
	pairing.ControlTransactionDecision: func(control pairing.Control) (pairing.AnswerSubject, error) {
		intent, err := artifacts.DecodeTransactionIntent(control.Canonical)
		if err != nil {
			return pairing.AnswerSubject{}, werr.Wrap(err)
		}

		return pairing.IntentSubject(ids.AccountID(intent.AccountID), ids.IntentID(intent.IntentID))
	},
	pairing.ControlAccountCertificate: func(control pairing.Control) (pairing.AnswerSubject, error) {
		certificate, err := artifacts.DecodeAccountCertificate(control.Canonical)
		if err != nil {
			return pairing.AnswerSubject{}, werr.Wrap(err)
		}

		return pairing.CertificateSubject(
			ids.AccountID(certificate.AccountID),
			certificate.KeyEpoch,
			certificate.Hash(),
		)
	},
	pairing.ControlVaultInvitation: func(control pairing.Control) (pairing.AnswerSubject, error) {
		manifest, err := artifacts.DecodeVaultManifest(control.Canonical)
		if err != nil {
			return pairing.AnswerSubject{}, werr.Wrap(err)
		}

		return pairing.VaultVersionSubject(ids.VaultID(manifest.VaultID), manifest.Hash())
	},
}

// attemptSubject names a session by the account an artifact names and the
// attempt the frame names.
func attemptSubject(accountID uuid.UUID, attemptID ids.AttemptID) pairing.AnswerSubject {
	// An incomplete subject is left empty: an answer about it is dropped.
	subject, _ := pairing.AttemptSubject(ids.AccountID(accountID), attemptID)

	return subject
}

// vaultFrame names the kind of hub frame about a vault version an outcome
// answers. The contract's table lists other reasons, and other silences, for
// each, so one outcome of the node's vault state is answered per frame kind.
type vaultFrame int

const (
	// frameInvitation: an invitation to a vault version. Its row keeps no
	// silence: every outcome is answered.
	frameInvitation vaultFrame = iota
	// frameClientStop: a revision notice that the client stopped the
	// revision, which the node answers with its own decision on the version.
	frameClientStop
	// frameRevision: every other revision notice, and a vault lineage.
	frameRevision
)

// vaultReplyKind names what one outcome of a vault frame earns.
type vaultReplyKind int

const (
	// replyNone: nothing; the frame's row keeps silence for it.
	replyNone vaultReplyKind = iota
	// replyVerdict: the verdict answer about the vault version.
	replyVerdict
	// replyDecision: the node's own stored decision on the version, its
	// stored bytes; with no decision stored, the managers have not decided.
	replyDecision
	// replyOverload: the stream's CONTROL_OVERLOAD, for a frame the node
	// cannot take now and takes on its next delivery.
	replyOverload
)

// vaultReply is what one outcome of a vault frame earns.
type vaultReply struct {
	kind    vaultReplyKind
	verdict pairing.Verdict
}

// The replies the vault tables are written in.
//
//nolint:gochecknoglobals // immutable values of the tables below.
var (
	vaultSilent      = vaultReply{kind: replyNone, verdict: noVerdict}
	vaultDecision    = vaultReply{kind: replyDecision, verdict: noVerdict}
	vaultOverload    = vaultReply{kind: replyOverload, verdict: noVerdict}
	vaultUndecided   = vaultVerdict(pairing.NotYet(pairing.NotYetReasonVersionUndecided))
	vaultBehind      = vaultVerdict(pairing.NotYet(pairing.NotYetReasonVaultVersionBehind))
	vaultCheckFailed = vaultVerdict(pairing.Refused(pairing.RefusalReasonCheckFailed))
	vaultNotMember   = vaultVerdict(pairing.Refused(pairing.RefusalReasonNotParticipant))
	vaultLeft        = vaultVerdict(pairing.Refused(pairing.RefusalReasonVersionLeft))
)

// noVerdict is the verdict of a reply that gives none.
//
//nolint:gochecknoglobals // an immutable value.
var noVerdict = pairing.Verdict{NotYet: "", Refused: ""}

func vaultVerdict(verdict pairing.Verdict) vaultReply {
	return vaultReply{kind: replyVerdict, verdict: verdict}
}

// vaultHandlingReplies is what each outcome of the later-version path earns
// before the frame kind is applied. Refused outcomes are refined by their rule
// (vaultReasonReplies) and dropped ones by their drop reason
// (vaultDropReplies); they have no row here. A version deferred waits while
// another live acceptance of the node binds it: for its managers. A lineage
// the node keeps until the version it leads to arrives is a new
// participant's ordinary first step, and earns nothing. A frame the node's
// own bound on stored or joining vault versions left no room for, because
// every row it could give up is held by another unit, is answered as
// overload: the node takes it on a later delivery.
//
//nolint:gochecknoglobals,exhaustive // an immutable table; refused and dropped are refined below.
var vaultHandlingReplies = map[vault.Handling]vaultReply{
	vault.HandlingStoredPending:      vaultUndecided,
	vault.HandlingAnsweredStored:     vaultDecision,
	vault.HandlingNoRoom:             vaultOverload,
	vault.HandlingDeferred:           vaultUndecided,
	vault.HandlingLineageRequested:   vaultBehind,
	vault.HandlingLineageHeld:        vaultSilent,
	vault.HandlingLineageApplied:     vaultSilent,
	vault.HandlingNoticeApplied:      vaultSilent,
	vault.HandlingExpiryRecorded:     vaultSilent,
	vault.HandlingRemovalOfferStored: vaultUndecided,
	vault.HandlingRejectedByNode:     vaultDecision,
	vault.HandlingNoRejectionSlot:    vaultSilent,
	vault.HandlingIgnored:            vaultSilent,
}

// vaultReasonReplies is what a version refused for each rule earns. A
// version that leaves the node's seat to another holder does not seat the
// node; one on an earlier version of the node's chain, or in a vault the node
// gave up its seat in, continues a version the node left. A removal offer
// refused while another live acceptance of the node binds the version it
// follows waits for that version to become final, and the rules of the
// node's own rejection that only say it did not reject -- the deadline
// passed, the invitation is not pending, its deadline has not come, or its
// state changed -- leave nothing to say. Every other rule is a check the
// version failed.
//
//nolint:gochecknoglobals // an immutable table from one closed set to another.
var vaultReasonReplies = map[vault.Reason]vaultReply{
	vault.ReasonManifestInvalid:    vaultCheckFailed,
	vault.ReasonFirstVersion:       vaultCheckFailed,
	vault.ReasonNotNext:            vaultCheckFailed,
	vault.ReasonForkBelow:          vaultLeft,
	vault.ReasonShapeChanged:       vaultCheckFailed,
	vault.ReasonHolderNotFresh:     vaultCheckFailed,
	vault.ReasonQuorumLost:         vaultCheckFailed,
	vault.ReasonNoChange:           vaultCheckFailed,
	vault.ReasonWindowTooLong:      vaultCheckFailed,
	vault.ReasonCreatedInFuture:    vaultCheckFailed,
	vault.ReasonOwnSeatLost:        vaultNotMember,
	vault.ReasonOwnKeysChanged:     vaultCheckFailed,
	vault.ReasonNewcomerMisnamed:   vaultCheckFailed,
	vault.ReasonConflictRecorded:   vaultCheckFailed,
	vault.ReasonSiblingLive:        vaultSilent,
	vault.ReasonDeadlinePassed:     vaultSilent,
	vault.ReasonLineageMismatch:    vaultCheckFailed,
	vault.ReasonRootMismatch:       vaultCheckFailed,
	vault.ReasonMembershipReplaced: vaultLeft,
	vault.ReasonWithdrawn:          vaultCheckFailed,
	vault.ReasonNotPending:         vaultSilent,
	vault.ReasonNotDue:             vaultSilent,
	vault.ReasonStateChanged:       vaultSilent,
}

// vaultDropReplies is what a frame the node acted on in no way earns, for
// each drop reason. A frame about a vault the node holds no row of names a
// vault it takes no part in; an expired version of a vault it is joining
// whose predecessor it does not hold, and a removal offer deeper than the
// version after the node's current one, wait for versions it does not hold
// yet; a lineage another unit holds is taken on its next delivery. A frame
// whose version is stored already, or stands nowhere the frame could move
// it, and a lineage that meets a live acceptance of the node joining the
// vault -- its managers decided -- leave nothing to say. Every other drop is
// a check the frame failed.
//
//nolint:gochecknoglobals // an immutable table from one closed set to another.
var vaultDropReplies = map[vault.DropReason]vaultReply{
	vault.DropReasonUndecodable:     vaultCheckFailed,
	vault.DropReasonUnverified:      vaultCheckFailed,
	vault.DropReasonOtherVault:      vaultCheckFailed,
	vault.DropReasonRootMismatch:    vaultCheckFailed,
	vault.DropReasonLiveAcceptance:  vaultSilent,
	vault.DropReasonNotJoinable:     vaultCheckFailed,
	vault.DropReasonHeldLineageBusy: vaultOverload,
	vault.DropReasonEntryStored:     vaultSilent,
	vault.DropReasonVersionStored:   vaultSilent,
	vault.DropReasonNoVault:         vaultNotMember,
	vault.DropReasonLineageNotHeld:  vaultBehind,
	vault.DropReasonUnproven:        vaultCheckFailed,
	vault.DropReasonUnplaced:        vaultSilent,
	vault.DropReasonOfferAhead:      vaultBehind,
	vault.DropReasonNotOffered:      vaultCheckFailed,
}

// revisionReasons is what the row of a revision notice and a lineage lists;
// a client's stop is a notice outcome and has the same row.
//
//nolint:gochecknoglobals // an immutable list over closed sets.
var revisionReasons = []pairing.Verdict{
	pairing.NotYet(pairing.NotYetReasonVaultVersionBehind),
	pairing.NotYet(pairing.NotYetReasonVersionUndecided),
	pairing.Refused(pairing.RefusalReasonNotParticipant),
	pairing.Refused(pairing.RefusalReasonCheckFailed),
	pairing.Refused(pairing.RefusalReasonVersionLeft),
}

// vaultFrameReasons is, for each frame kind, the verdicts its row of the
// contract's table lists. A verdict a frame's row does not list is not given
// about that frame.
//
//nolint:gochecknoglobals // an immutable table over closed sets.
var vaultFrameReasons = map[vaultFrame][]pairing.Verdict{
	frameInvitation: {
		pairing.NotYet(pairing.NotYetReasonVersionUndecided),
		pairing.NotYet(pairing.NotYetReasonVaultVersionBehind),
		pairing.Refused(pairing.RefusalReasonNotParticipant),
		pairing.Refused(pairing.RefusalReasonCheckFailed),
		pairing.Refused(pairing.RefusalReasonVersionLeft),
	},
	frameClientStop: revisionReasons,
	frameRevision:   revisionReasons,
}

// handledReply is what one outcome of the later-version path earns, before
// the frame kind is applied. A refused outcome of a rule this build does not
// name is a check the version failed; a drop it does not name leaves nothing
// to say.
func handledReply(handled vault.Handled) vaultReply {
	//nolint:exhaustive // the default arm is every handling with a row of its own.
	switch handled.Handling {
	case vault.HandlingRefused:
		reply, known := vaultReasonReplies[handled.Reason]
		if !known {
			return vaultCheckFailed
		}

		return reply
	case vault.HandlingDropped:
		return vaultDropReplies[handled.Drop]
	default:
		return vaultHandlingReplies[handled.Handling]
	}
}

// vaultReplyFor is what one outcome earns on a frame of the given kind.
//
// An invitation keeps no silence: an outcome that says nothing elsewhere is
// a version the node will not take as an invitation, a check it failed. A
// revision frame says only what its row lists, and nothing otherwise: a
// frame the node applied or already holds, and a lineage it keeps. Only a
// client's stop is answered with the node's decision, and only with one the
// node stored.
func vaultReplyFor(handled vault.Handled, frame vaultFrame) vaultReply {
	reply := handledReply(handled)

	if reply.kind == replyDecision {
		return decisionReply(handled, frame)
	}

	if reply.kind == replyNone && frame == frameInvitation {
		return vaultCheckFailed
	}

	if reply.kind == replyVerdict && !slices.Contains(vaultFrameReasons[frame], reply.verdict) {
		return vaultSilent
	}

	return reply
}

// decisionReply is what an outcome answered with the node's decision earns on
// a frame of the given kind: the decision on an invitation, and on a client's
// stop when the node stored one; nothing on any other frame.
func decisionReply(handled vault.Handled, frame vaultFrame) vaultReply {
	if frame == frameInvitation || (frame == frameClientStop && handled.Answer != nil) {
		return vaultDecision
	}

	return vaultSilent
}

// firstVersionRefusals is the verdict each refusal of a vault's first version
// earns: a version that does not name this node, or names it under keys that
// are not its own, does not seat it; every other refusal is a check the
// version failed. A refusal this table does not name is no answer: the
// control stays due, as for a storage failure.
//
//nolint:gochecknoglobals // an immutable table from the announce path's refusals to the contract's.
var firstVersionRefusals = []struct {
	cause   error
	verdict pairing.Verdict
}{
	{errorz.VaultNotParticipant, pairing.Refused(pairing.RefusalReasonNotParticipant)},
	{errorz.VaultImmutableMismatch, pairing.Refused(pairing.RefusalReasonCheckFailed)},
	{errorz.VaultManifestInvalid, pairing.Refused(pairing.RefusalReasonCheckFailed)},
	{errorz.VaultAccessRuleInvalid, pairing.Refused(pairing.RefusalReasonCheckFailed)},
	{errorz.VaultExpired, pairing.Refused(pairing.RefusalReasonCheckFailed)},
}

// firstVersionVerdict is the verdict a refusal of a vault's first version
// earns, and false for a cause that is no refusal.
func firstVersionVerdict(cause error) (pairing.Verdict, bool) {
	for _, refusal := range firstVersionRefusals {
		if errors.Is(cause, refusal.cause) {
			return refusal.verdict, true
		}
	}

	return noVerdict, false
}

// vaultAnswer builds what a reply about one vault version says: the verdict
// answer about the subject, the node's stored decision, the stream's
// CONTROL_OVERLOAD, or nothing.
func vaultAnswer(
	reply vaultReply, decision *vault.StoredAcceptance, about announcement,
) (*pairing.SignerFrame, error) {
	//nolint:exhaustive // replyNone is silence, after the switch.
	switch reply.kind {
	case replyVerdict:
		log.Debug().Str("subject", string(about.subject.Kind)).Str("verdict", reply.verdict.String()).
			Msg("answering a hub frame about a vault version")

		return answerFrame(about.subject, reply.verdict), nil
	case replyDecision:
		if decision == nil {
			return answerFrame(about.subject, pairing.NotYet(pairing.NotYetReasonVersionUndecided)), nil
		}

		return answer(pairing.ResponseVaultAcceptance, decision.ArtifactBytes)
	case replyOverload:
		return overloaded("another unit holds a row of this vault the frame needs; retry this frame", about), nil
	default:
	}

	return nil, nil //nolint:nilnil // the frame's row keeps silence for this outcome.
}
