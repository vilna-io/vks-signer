package vault

import (
	"time"

	"github.com/gokern/null"
	"github.com/gokern/transition"
	"github.com/gokern/werr/v2"
)

// stateTransitions is the vault's table. invited is left by the manager's
// verdict, which carries the decision artifact it signed. accepted and
// rejected are ends, and expired has no writer at all -- a vault whose window
// closed is refused at the decide door, never rewritten over. A vault this
// node joins through a later version is created joining and leaves it only
// to become joined, once the proposal its managers accepted became final;
// joined is an end. Nothing else enters joining or joined: no first-version
// state leads to them, and the database refuses the same moves.
var stateTransitions = transition.New(map[State][]State{
	StateInvited:  {StateAccepted, StateRejected},
	StateAccepted: nil,
	StateRejected: nil,
	StateExpired:  nil,
	StateJoining:  {StateJoined},
	StateJoined:   nil,
})

// allow asks the table whether the move is declared. The refusal carries both
// states and matches transition.ErrForbidden.
func (v *Vault) allow(to State) error {
	return werr.Wrap(stateTransitions.Check(v.State, to))
}

// Accept commits the manager's acceptance: the state moves and the signed
// VaultAcceptance this signer stored rides with it, so the row is the one
// fact every later resend reads. The stored artifact travels beside both
// verdicts -- a rejection stores its own refusal artifact -- so the field is
// the decision's record, not a claim the manager accepted.
//
// The table admits the move from invited only. The decide path settles every
// other situation -- an already committed decision, a closed window -- before
// asking, and the method holds the same line for any caller that arrives
// without having settled.
func (v *Vault) Accept(stored *StoredAcceptance, now time.Time) error {
	return v.decide(StateAccepted, stored, now)
}

// Reject commits the manager's rejection, carrying its artifact the way
// Accept does.
func (v *Vault) Reject(stored *StoredAcceptance, now time.Time) error {
	return v.decide(StateRejected, stored, now)
}

func (v *Vault) decide(to State, stored *StoredAcceptance, now time.Time) error {
	err := v.allow(to)
	if err != nil {
		return err
	}

	v.State = to
	v.Acceptance = stored
	v.DecidedAt = null.From(now)
	v.UpdatedAt = now

	return nil
}

// Accepted reports whether the manager's acceptance was committed. The
// admission path and the signing roster refuse a vault whose owner never
// accepted it, and the settle path reads it back as the verdict that was
// stored.
func (s State) Accepted() bool { return s == StateAccepted }

// AwaitingDecision reports whether the manager may still decide this vault.
// The decide path answers anything else with "not pending a manager
// decision", and the API surface refuses a decide against a decided vault for
// the same reason.
func (s State) AwaitingDecision() bool { return s == StateInvited }

// Expired reports whether the vault is recorded past its window. The state is
// written by the expiry sweep (workers/expirysweep), not by a domain command, so
// no transition leads to it; the decide path answers it distinctly from a
// still-running window.
func (s State) Expired() bool { return s == StateExpired }
