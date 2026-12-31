package announcementresponder

import (
	"sync/atomic"

	"github.com/gokern/werr/v2"
	"github.com/google/uuid"
	"github.com/rs/zerolog/log"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
)

// Every answer this node gives to work the hub delivered is built in this
// file, and only here. An answer names the subject the hub delivered -- taken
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

// frameOf is the kind of control frame that runs an attempt of the row's kind
// and key epoch.
func frameOf(attempt *account.Attempt) attemptFrame {
	switch attempt.Kind {
	case account.AttemptKindActivation:
		return frameSelfTest
	case account.AttemptKindSigning:
		return frameSigning
	case account.AttemptKindDKG:
		if attempt.KeyEpoch > 0 {
			return frameChange
		}

		return frameKeyGeneration
	default:
		return frameKeyGeneration
	}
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
)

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
