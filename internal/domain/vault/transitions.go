package vault

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/gokern/null"
	"github.com/gokern/werr/v2"
)

// ErrTransitionForbidden wraps every refused state move this package
// performs. The message names the state the row was in and the state the
// command was asked for.
var ErrTransitionForbidden = errors.New("state transition is not allowed")

// stateTransitions is the vault's table. invited is the only state a command
// leaves: the manager's verdict carries the decision artifact it signed, and
// nothing else moves the row. accepted and rejected are ends, and expired has
// no writer at all -- a vault whose window closed is refused at the decide
// door, never rewritten over.
//
//nolint:gochecknoglobals // the transition contract itself: immutable after init, read-only at runtime.
var stateTransitions = map[State][]State{
	StateInvited:  {StateAccepted, StateRejected},
	StateAccepted: nil,
	StateRejected: nil,
	StateExpired:  nil,
}

func edgeAdmitted(from, to State) bool {
	return slices.Contains(stateTransitions[from], to)
}

func forbidden(from, to fmt.Stringer) error {
	return werr.Wrapf(ErrTransitionForbidden, "from %s to %s", from, to)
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
	if !edgeAdmitted(v.State, to) {
		return forbidden(v.State, to)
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

// Expired reports whether the vault is recorded past its window. Nothing in
// this signer writes the state; the predicate exists because the decide path
// answers it distinctly from a still-running window.
func (s State) Expired() bool { return s == StateExpired }
