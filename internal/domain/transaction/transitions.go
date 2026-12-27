package transaction

import (
	"errors"
	"time"

	"github.com/gokern/null"
	"github.com/gokern/transition"
	"github.com/gokern/werr/v2"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// stateTransitions governs manager decisions, signing adoption, and results.
// Signing can repoint to a replacement attempt without failing the parent.
// Ingress refusals become terminal records so redelivery receives the same answer.
// A transaction of a key epoch its account left fails from pending_decision,
// approved, or signing once its attempt ended without success
// (CloseForKeyEpoch); Fail, the ingress refusal, takes an undecided row only.
// Time-window expiry is checked at decision and adoption boundaries, and an
// undecided or unsigned intent past its window is moved to expired by the
// expiry sweep.
var stateTransitions = transition.New(map[State][]State{
	StatePendingDecision:        {StateApproved, StateRejected, StateFailed},
	StateApproved:               {StateSigning, StateFailed},
	StateSigning:                {StateSigning, StateParticipationCompleted, StateSigned, StateFailed},
	StateParticipationCompleted: {StateSigning},
	StateRejected:               nil,
	StateSigned:                 nil,
	StateFailed:                 nil,
	StateExpired:                nil,
})

// allow asks the table whether the move is declared. The refusal carries both
// states and matches transition.ErrForbidden.
func (t *Transaction) allow(to State) error {
	return werr.Wrap(stateTransitions.Check(t.State, to))
}

// Approve commits the manager's approval: the state moves and the signed
// TransactionApproval this signer stored rides with it. The settle path
// guarantees the row was awaiting a decision -- both on the unlocked read and
// again under the lock -- and the method holds that line for any caller that
// arrives without having settled.
func (t *Transaction) Approve(decision *StoredDecision, now time.Time) error {
	return t.decide(StateApproved, decision, now)
}

// Reject commits the manager's rejection, carrying its artifact the way
// Approve does.
func (t *Transaction) Reject(decision *StoredDecision, now time.Time) error {
	return t.decide(StateRejected, decision, now)
}

func (t *Transaction) decide(to State, decision *StoredDecision, now time.Time) error {
	err := t.allow(to)
	if err != nil {
		return err
	}

	t.State = to
	t.Decision = decision
	t.UpdatedAt = now

	return nil
}

// StartSigning points the transaction at an adopted signing attempt and moves
// it into signing. From signing the move is the remint repoint -- the table's
// one self-edge: the fresh identifier replaces a terminal attempt, and the
// approval, the bytes and the result slot stay exactly as they were.
//
// The adopt path has already verified the stored approval and settled the
// replacement rules before asking; the method enforces the shape those guards
// produce, so no second caller can repoint a row that never carried them.
func (t *Transaction) StartSigning(attemptID ids.AttemptID, now time.Time) error {
	err := t.allow(StateSigning)
	if err != nil {
		return err
	}

	t.SigningAttemptID = attemptID
	t.State = StateSigning
	t.UpdatedAt = now

	return nil
}

// MarkParticipationCompleted records local MPC completion without a result.
// It preserves the approved decision, current attempt and empty result slot.
func (t *Transaction) MarkParticipationCompleted(now time.Time) error {
	err := t.allow(StateParticipationCompleted)
	if err != nil {
		return err
	}
	t.State = StateParticipationCompleted
	t.UpdatedAt = now

	return nil
}

// MarkSigned stores the terminal result: the raw transaction, its on-chain
// hash and the exact signed payload, byte for byte, with the attempt that
// produced them left in place.
//
// The table admits the move from signing only. A result arriving over a row
// that no longer points at the producing attempt is refused by the store
// above this method, which answers it with the superseded vocabulary the Hub
// and the manager already read.
func (t *Transaction) MarkSigned(result *StoredResult, now time.Time) error {
	err := t.allow(StateSigned)
	if err != nil {
		return err
	}

	t.State = StateSigned
	t.Result = result
	t.UpdatedAt = now

	return nil
}

// ReasonIntentInvalid is the failure code an intent refused at ingress is
// recorded under. It is the relay code's own spelling, the same word the
// refused attempt row records for the same class (workers/announcementresponder's
// terminalFor), so the frame the Hub receives, the row a manager reads and
// the audit entry all say one thing.
const ReasonIntentInvalid = "INTENT_INVALID"

// ErrReasonMissing reports a terminal failure asked for without a reason to
// record it under. The stored row must carry one -- it is what a manager and
// the Hub read the refusal as -- so the empty string is refused here rather
// than left for the storage CHECK to reject with nothing typed to say.
var ErrReasonMissing = errors.New("a terminal failure records no reason")

// Fail records a refusal over a transaction no manager will ever decide: the
// row is written terminally, with the reason the refusal is known by, and
// carries no decision, no attempt and no result.
//
// It is admitted from pending_decision alone, by its own check: the table
// leads approved and signing rows to failed as well, for CloseForKeyEpoch.
// Every other state either carries a manager decision this command would
// silently discard, or is terminal already; the signing path's own failures do not come through here
// (they end the ATTEMPT and leave the transaction in signing, which is what
// lets the Hub remint).
func (t *Transaction) Fail(code string, now time.Time) error {
	if code == "" {
		return werr.Wrap(ErrReasonMissing)
	}

	// The table also leads approved and signing rows to failed, which only
	// the closure for a key epoch change takes: an ingress refusal is of an
	// undecided row.
	if t.State != StatePendingDecision {
		return werr.Wrap(&transition.Error[State]{From: t.State, To: StateFailed})
	}

	err := t.allow(StateFailed)
	if err != nil {
		return err
	}

	t.State = StateFailed
	t.FailureCode = null.From(code)
	t.UpdatedAt = now

	return nil
}

// ReasonKeyEpochChanged is the failure code of a transaction closed because
// its account moved to a later key epoch: nothing signs under the key epoch
// the transaction is bound to any more.
const ReasonKeyEpochChanged = "account.key_epoch_changed"

// CloseForKeyEpoch fails a transaction bound to a key epoch its account left,
// under ReasonKeyEpochChanged. It keeps whatever the row carries: a manager's
// approval, and the attempt a signing row was signing under. The switch of
// an account closes such rows in bulk by its own statements
// (TransactionFailOfOtherEpochs, TransactionFailSigningOfOtherEpochs and, at
// restart, TransactionFailSigningLeftBehind); this command is the same move
// for one row.
//
// The table admits it from pending_decision, approved and signing. A signing
// row is closed only once its attempt ended without success, which its
// caller judges: a live attempt may still store its result.
func (t *Transaction) CloseForKeyEpoch(now time.Time) error {
	err := t.allow(StateFailed)
	if err != nil {
		return err
	}

	t.State = StateFailed
	t.FailureCode = null.From(ReasonKeyEpochChanged)
	t.UpdatedAt = now

	return nil
}

// RefusedAtIngress reports whether this row is a refusal recorded before any
// manager ever saw the intent, rather than a transaction that failed later.
//
// The two shapes of failed are told apart by the decision: an ingress refusal
// carries none, because the intent never reached a manager. The announce path
// reads it to answer a redelivery from the record, without asking the chain
// family about bytes it has already refused.
//
// A row closed for a key epoch change before any manager decided it carries
// no decision either, and is not an ingress refusal: its code says the
// account moved on, not that the intent was invalid, so the predicate
// leaves it out by its reason.
//
// The reason is part of the predicate rather than an assumption its callers
// make: what they answer the Hub with is the recorded code, so a row that
// carries none is not a refusal they can answer FROM. The storage CHECK
// requires one for every terminal shape, which makes the third clause
// unreachable through the adapter -- and the point is that a decoder or a
// double that yields such a row is answered here instead of dereferencing a
// nil pointer on the Hub-facing ingress.
func (t *Transaction) RefusedAtIngress() bool {
	return t != nil && t.State == StateFailed && t.Decision == nil && t.FailureCode.Valid &&
		t.FailureCode.Val != ReasonKeyEpochChanged
}

// AwaitingDecision reports whether the manager may still decide this
// transaction. The decide path answers anything else with "not pending a
// manager decision".
func (s State) AwaitingDecision() bool { return s == StatePendingDecision }

// Expired reports whether the transaction is recorded past its window.
// The state is written by the expiry sweep (workers/expirysweep), not by a
// domain command, so no transition leads to it; the predicate exists because the
// decide path answers it distinctly from a still-running window.
func (s State) Expired() bool { return s == StateExpired }

// Signed reports whether the row stores its result. The remint rules read it
// twice: a signed row refuses a replacement attempt outright (the result is
// stored, and nothing may point the row at work that could contradict it),
// and a result arriving for an already signed row is answered from what is
// stored.
func (s State) Signed() bool { return s == StateSigned }

// Adoptable reports whether a signing attempt may be adopted over this row at
// all. It is the cheapest and most general rung of the adoption ladder: a row
// that lapsed, was rejected or failed admits no attempt whatever decision it
// carries. signed is admitted here on purpose, and the refusal above it names
// the attempt whose result the row already stores -- a reason an operator can
// act on, which a general state refusal in front of it would replace with
// less.
func (s State) Adoptable() bool {
	return s == StateApproved || s == StateSigning || s == StateParticipationCompleted || s == StateSigned
}
