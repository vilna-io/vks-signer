package announcementresponder

import (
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
// to name -- earns no answer: the frame is dropped and logged, and the hub
// delivers it again.
func answerFrame(subject pairing.AnswerSubject, verdict pairing.Verdict) *pairing.SignerFrame {
	answer, err := pairing.NewAnswer(subject, verdict)
	if err != nil {
		log.Warn().Err(err).Str("verdict", verdict.String()).
			Msg("a frame names no subject this node can answer, dropping it")

		return nil
	}

	//nolint:exhaustruct_v5 // a tagged union: the kind names the one arm that is set.
	return &pairing.SignerFrame{Kind: pairing.SignerFrameAnswer, Answer: answer}
}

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

// attemptStateVerdicts is the verdict each terminal attempt state earns that
// records no failure of its own: the run's deadline passed, or its live state
// was lost. A failed attempt earns the verdict of its failure
// (attemptFailureVerdicts); pending and running attempts earn none, they are
// answered by their run.
//
//nolint:gochecknoglobals,exhaustive // an immutable table; live, succeeded and failed states have no row here.
var attemptStateVerdicts = map[account.AttemptState]pairing.Verdict{
	account.AttemptStateExpired:         pairing.Refused(pairing.RefusalReasonAttemptFailed),
	account.AttemptStateNativeStateLost: pairing.Refused(pairing.RefusalReasonAttemptFailed),
}

// attemptFailureVerdicts is the verdict each recorded attempt failure earns.
// Only a run ended because the node left its vault version says so; every
// other run ended without a result, and a new run is needed.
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

// failureVerdict is the verdict one recorded failure earns. A code the node
// cannot read as a failure is still a run that ended without a result.
func failureVerdict(failure account.AttemptFailure) pairing.Verdict {
	verdict, known := attemptFailureVerdicts[failure]
	if !known {
		return pairing.Refused(pairing.RefusalReasonAttemptFailed)
	}

	return verdict
}

// attemptVerdict is the verdict a terminal attempt row earns, from what the
// row records and nothing else.
func attemptVerdict(attempt *account.Attempt) pairing.Verdict {
	if attempt.State == account.AttemptStateFailed {
		return failureVerdict(account.AttemptFailure(attempt.ErrorCode.Val))
	}

	verdict, known := attemptStateVerdicts[attempt.State]
	if !known {
		return pairing.Refused(pairing.RefusalReasonAttemptFailed)
	}

	return verdict
}

// intentVerdicts is the verdict each refusal of a transaction intent earns,
// in the order the causes are asked. Only a check the intent's own bytes fail
// is check_failed, and that one answer is the one the transport remembers
// for the same bytes; a refusal that rests on the node's own state, which can
// still move, says the node does not take part in the subject yet.
//
//nolint:gochecknoglobals // an immutable table from the node's refusals to the contract's.
var intentVerdicts = map[intentRefusal]pairing.Verdict{
	intentInvalid:       pairing.Refused(pairing.RefusalReasonCheckFailed),
	intentConflicting:   pairing.Refused(pairing.RefusalReasonCheckFailed),
	intentOutOfWindow:   pairing.Refused(pairing.RefusalReasonCheckFailed),
	intentUnknownState:  pairing.Refused(pairing.RefusalReasonNotParticipant),
	intentNotApproved:   pairing.Refused(pairing.RefusalReasonCheckFailed),
	intentAttemptReused: pairing.Refused(pairing.RefusalReasonCheckFailed),
	intentSignerExpired: pairing.Refused(pairing.RefusalReasonAttemptFailed),
}

// intentRefusal names why the node refused a transaction intent or a signing
// attempt of one.
type intentRefusal int

const (
	// intentInvalid: the intent is invalid for the account it names.
	intentInvalid intentRefusal = iota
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

	return answerFrame(about.subject, verdict)
}

// ConflictAnswer is the answer to a control whose bytes differ from the ones
// already queued under its key: check_failed, about the subject the arriving
// frame names. A frame that names no subject this node can decode earns none.
//
// It is the one answer the transport sends on its own, because it is judged
// before any reaction runs: the lane that holds the first frame finds the
// second.
func ConflictAnswer(control pairing.Control) *pairing.SignerFrame {
	return answerFrame(conflictSubject(control), pairing.Refused(pairing.RefusalReasonCheckFailed))
}

// conflictSubject is the subject of an attempt-bearing control, read from
// the frame's own attempt id and the account its artifact names. A control
// without an attempt is keyed by its own bytes and never conflicts.
//
//nolint:exhaustive // only the attempt-bearing classes can conflict under one key.
func conflictSubject(control pairing.Control) pairing.AnswerSubject {
	var accountID ids.AccountID

	switch control.Class {
	case pairing.ControlAccountManifest:
		accountID = control.AccountID
	case pairing.ControlActivationRequest:
		challenge, err := artifacts.DecodeActivationChallenge(control.Canonical)
		if err == nil {
			accountID = ids.AccountID(challenge.AccountID)
		}
	case pairing.ControlSigningAttempt:
		intent, err := artifacts.DecodeTransactionIntent(control.Canonical)
		if err == nil {
			accountID = ids.AccountID(intent.AccountID)
		}
	default:
	}

	// An incomplete subject is left empty: an answer about it is dropped.
	subject, _ := pairing.AttemptSubject(accountID, control.AttemptID)

	return subject
}

// attemptSubject names a session by the account an artifact names and the
// attempt the frame names.
func attemptSubject(accountID uuid.UUID, attemptID ids.AttemptID) pairing.AnswerSubject {
	// An incomplete subject is left empty: an answer about it is dropped.
	subject, _ := pairing.AttemptSubject(ids.AccountID(accountID), attemptID)

	return subject
}
