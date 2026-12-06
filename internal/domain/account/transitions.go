package account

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

// Transition tables describe moves performed by entity commands. Bulk
// repository transitions are documented separately because they change stored
// state without invoking an entity command.

// stateTransitions is the account's table. provisioning is the only state a
// command leaves: a certificate activation publishes the projection
// (provisioning -> active), the Hub's AccountClosed control retires the
// account (provisioning -> failed). active and failed are ends -- the
// closure path refuses an active account, and a terminal one is answered as
// already terminal without moving. Every declared state is a key; nil means
// no outgoing edges.
//
//nolint:gochecknoglobals // the transition contract itself: immutable after init, read-only at runtime.
var stateTransitions = map[State][]State{
	StateActive:       nil,
	StateFailed:       nil,
	StateProvisioning: {StateActive, StateFailed},
}

// attemptStateTransitions is the attempt's table. Attempts are
// monotonic-terminal: the four terminal states have no outgoing edges, and a
// row that recorded its outcome is answered from what it recorded. Every
// terminal state is reachable from both live states, because a control may
// close an attempt that is waiting or already running.
//
// running -> running is the restamp a re-announced attempt takes on the
// signing path; the ceremony path no-ops on a running row before asking. The
// restart reconciliation writes the same two rows to native_state_lost in
// bulk (CeremonyAttemptMarkNonTerminalNativeStateLost), mirroring what
// LoseNativeState does one row at a time.
//
//nolint:gochecknoglobals // the transition contract itself: immutable after init, read-only at runtime.
var attemptStateTransitions = map[AttemptState][]AttemptState{
	AttemptStatePending: {
		AttemptStateRunning, AttemptStateSucceeded,
		AttemptStateFailed, AttemptStateExpired, AttemptStateNativeStateLost,
	},
	AttemptStateRunning: {
		AttemptStateRunning, AttemptStateSucceeded,
		AttemptStateFailed, AttemptStateExpired, AttemptStateNativeStateLost,
	},
	AttemptStateSucceeded:       nil,
	AttemptStateFailed:          nil,
	AttemptStateExpired:         nil,
	AttemptStateNativeStateLost: nil,
}

// epochStateTransitions is the epoch's table, and it holds the ceremony walk
// only: preparing -> material_pending -> attested -> self_tested -> active,
// forward only, with skips admitted (a DKG outcome walks straight to
// attested). retired, failed and quarantined carry no rank on purpose -- they
// are ends rather than steps, and no ceremony outcome may write one.
//
// The terminal-ward edges the database also sees are written by bulk
// repository statements, not by an entity command: AccountEpochClose moves
// the four open states to failed on account closure (an active epoch is
// deliberately left alone), and AccountEpochQuarantineWithQuarantinedMaterial
// moves them to quarantined after a restart destroyed the share's native
// state. retired has no writer in this tree; the succession path that retires
// a failed account's predecessor keeps its edge unmerged.
//
//nolint:gochecknoglobals // the transition contract itself: immutable after init, read-only at runtime.
var epochStateTransitions = map[EpochState][]EpochState{
	EpochStatePreparing: {
		EpochStateMaterialPending, EpochStateAttested, EpochStateSelfTested, EpochStateActive,
	},
	EpochStateMaterialPending: {EpochStateAttested, EpochStateSelfTested, EpochStateActive},
	EpochStateAttested:        {EpochStateSelfTested, EpochStateActive},
	EpochStateSelfTested:      {EpochStateActive},
	EpochStateActive:          nil,
	EpochStateRetired:         nil,
	EpochStateFailed:          nil,
	EpochStateQuarantined:     nil,
}

// materialStateTransitions defines allowed material states. Activate is an
// entity command; repository bulk updates abandon material on account closure
// or quarantine pending shares after lost native state. Abandoned material is
// retained, not deleted, and retired currently has no writer.
//
//nolint:gochecknoglobals // the transition contract itself: immutable after init, read-only at runtime.
var materialStateTransitions = map[MaterialState][]MaterialState{
	MaterialStatePending:     {MaterialStateActive},
	MaterialStateActive:      nil,
	MaterialStateRetired:     nil,
	MaterialStateQuarantined: nil,
	MaterialStateAbandoned:   nil,
}

func edgeAdmitted[T comparable](table map[T][]T, from, to T) bool {
	return slices.Contains(table[from], to)
}

func forbidden(from, to fmt.Stringer) error {
	return werr.Wrapf(ErrTransitionForbidden, "from %s to %s", from, to)
}

// Activate publishes a certificate activation: the account leaves
// provisioning and the projection gains the key epoch, public key and address
// the certificate carries. The active projection is denormalized onto this
// row on purpose, so the activation writes it here and not beside it; a stale
// failure code is cleared, because a certificate is a statement the account
// is alive.
//
// The table admits the move from provisioning only. The service answers an
// already-active account as a no-op and refuses a terminal one before asking;
// the method enforces the same shape so no second caller can bypass it.
func (a *Account) Activate(
	keyEpoch int64, certificateHash, address string, publicKey []byte, now time.Time,
) error {
	if !edgeAdmitted(stateTransitions, a.State, StateActive) {
		return forbidden(a.State, StateActive)
	}

	a.State = StateActive
	a.KeyEpoch = keyEpoch
	a.ActiveCertificateHash = null.From(certificateHash)
	a.PublicKey = publicKey
	a.Address = null.From(address)
	a.FailureCode = null.Null[string]{}
	a.UpdatedAt = now

	return nil
}

// Close applies the Hub's AccountClosed terminal statement: the account is
// failed, the closure reason rides in the failure code, and no command moves
// it afterwards. The table admits the move from provisioning only -- the
// service refuses to close an active account and answers an already terminal
// one without writing -- so the method refuses what the service would have
// refused.
func (a *Account) Close(reason string, now time.Time) error {
	if !edgeAdmitted(stateTransitions, a.State, StateFailed) {
		return forbidden(a.State, StateFailed)
	}

	a.State = StateFailed
	a.FailureCode = null.From(reason)
	a.UpdatedAt = now

	return nil
}

// Run moves an adopted attempt into RUNNING and stamps the instant the native
// work started.
//
// running -> running is the one self-edge in the table, and it is behavior
// rather than tolerance: the Hub re-announces an attempt this signer is
// already working, and the signing path answers the re-announcement by
// restamping the start instant. The ceremony path no-ops on a running row
// before asking, so each Begin path keeps the shape it has today.
func (a *Attempt) Run(now time.Time) error {
	if !edgeAdmitted(attemptStateTransitions, a.State, AttemptStateRunning) {
		return forbidden(a.State, AttemptStateRunning)
	}

	a.State = AttemptStateRunning
	a.StartedAt = null.From(now)
	a.UpdatedAt = now

	return nil
}

// Succeed records an attempt's terminal success. A non-nil response stores
// the exact bytes and their hash; a nil one records a participation -- a
// quorum member that finished its part without producing the result, the
// shape migration 000003 admits for exactly this participant.
//
// The start instant is backfilled when the row never got one; the schema's
// lifecycle check requires a start for this terminal shape.
func (a *Attempt) Succeed(response []byte, responseHash string, now time.Time) error {
	if !edgeAdmitted(attemptStateTransitions, a.State, AttemptStateSucceeded) {
		return forbidden(a.State, AttemptStateSucceeded)
	}

	if response != nil {
		a.ResponseBytes = response
		a.ResponseHash = null.From(responseHash)
	}
	a.State = AttemptStateSucceeded
	a.backfillStartedAt(now)
	a.EndedAt = null.From(now)
	a.UpdatedAt = now

	return nil
}

// Fail records a terminal failure under the given reason, which the row
// stores verbatim: the failure codes are stable answers the Hub reads, not
// diagnostics.
//
// The start instant is backfilled when the row never got one; the schema's
// lifecycle check requires a start for this terminal shape.
func (a *Attempt) Fail(code string, now time.Time) error {
	if !edgeAdmitted(attemptStateTransitions, a.State, AttemptStateFailed) {
		return forbidden(a.State, AttemptStateFailed)
	}

	a.State = AttemptStateFailed
	a.ErrorCode = null.From(code)
	a.backfillStartedAt(now)
	a.EndedAt = null.From(now)
	a.UpdatedAt = now

	return nil
}

// Expire records that the deadline both sides agreed on has passed, under the
// one reason the remint rule reads: the Hub mints a replacement only after
// attempt_expired or native_state_lost, and this spelling is what
// Attempt.Remintable matches.
//
// The start instant is deliberately not invented: an attempt that expired
// before it ever started has none, and the schema's lifecycle check does not
// ask one for this shape.
func (a *Attempt) Expire(now time.Time) error {
	if !edgeAdmitted(attemptStateTransitions, a.State, AttemptStateExpired) {
		return forbidden(a.State, AttemptStateExpired)
	}

	code := ReasonAttemptExpired
	a.State = AttemptStateExpired
	a.ErrorCode = null.From(code)
	a.EndedAt = null.From(now)
	a.UpdatedAt = now

	return nil
}

// LoseNativeState records that the computation this attempt was running is
// gone in a way no process can resume. The reason it records is the one
// Attempt.Remintable matches beside attempt_expired, so saying exactly this
// is what lets the Hub mint a replacement while the immutable parent is
// still valid.
//
// The bulk write at restart (CeremonyAttemptMarkNonTerminalNativeStateLost)
// mirrors this command for every row the dying process left live: same two
// states, same reason, same start-instant backfill.
func (a *Attempt) LoseNativeState(now time.Time) error {
	if !edgeAdmitted(attemptStateTransitions, a.State, AttemptStateNativeStateLost) {
		return forbidden(a.State, AttemptStateNativeStateLost)
	}

	code := ReasonNativeStateLost
	a.State = AttemptStateNativeStateLost
	a.ErrorCode = null.From(code)
	a.backfillStartedAt(now)
	a.EndedAt = null.From(now)
	a.UpdatedAt = now

	return nil
}

// Terminate records the terminal shape a worker's classification produced,
// through the command that owns it: Expire pins attempt_expired and invents
// no start instant, LoseNativeState pins its own reason, and anything else is
// a failure under the code it was given.
//
// The mapping lives here rather than beside each caller because two callers
// record the same terminal table -- the ceremony attempt's and the signing
// attempt's -- and a state that meant attempt_expired on one path and a
// verbatim code on the other would tell the Hub two stories about one
// vocabulary. A live state has no arm of its own: the worker's table never
// produces one, and Fail's own row in the transition table decides what a
// state that reaches the default may do.
//
// The two pinned shapes REFUSE a reason other than their own instead of
// dropping it. Their reason is not a diagnostic the command is free to
// improve on: Remintable matches those exact two spellings, so a caller that
// asked for expired under some other word was asking for a row this command
// cannot write, and answering it with a row it did not ask for is how the two
// callers end up telling different stories after all. Every caller in this
// build takes its pair from one table (workers/announcementresponder's terminalFor), so the
// refusal names a wiring mistake, not a condition.
//
//nolint:exhaustive // the three terminal shapes are the whole mapping; live states have no arm here.
func (a *Attempt) Terminate(state AttemptState, code string, now time.Time) error {
	switch state {
	case AttemptStateExpired:
		if code != ReasonAttemptExpired {
			return mismatchedReason(state, code, ReasonAttemptExpired)
		}

		return a.Expire(now)
	case AttemptStateNativeStateLost:
		if code != ReasonNativeStateLost {
			return mismatchedReason(state, code, ReasonNativeStateLost)
		}

		return a.LoseNativeState(now)
	default:
		return a.Fail(code, now)
	}
}

// ErrReasonMismatch reports a terminal state asked for under a reason that is
// not the one that state records.
var ErrReasonMismatch = errors.New("terminal reason is not the one this state records")

func mismatchedReason(state AttemptState, given, pinned string) error {
	return werr.Wrapf(ErrReasonMismatch, "%s records %s, not %s", state, pinned, given)
}

// backfillStartedAt invents a start instant for an attempt that reached its
// end without one being recorded. Expire is the one command that never calls
// it.
func (a *Attempt) backfillStartedAt(now time.Time) {
	if !a.StartedAt.Valid {
		a.StartedAt = null.From(now)
	}
}

// Advance moves the epoch forward along the ranked walk. Skips are admitted
// -- a DKG outcome walks straight to attested. A move to the state the epoch
// already holds moves nothing and reports false: a Hub announcing a fresh
// activation for an already active epoch is ordinary reconciliation, not a
// transition, and the caller answers it without rewriting the row. The first
// result is that verdict -- whether the epoch moved.
//
// The table admits forward moves between ranked states only. retired, failed
// and quarantined are ends written by the paths that own them (the account
// closure and the quarantine sweep, both bulk statements named in the
// table's comment), and no ceremony outcome may write or undo one.
func (e *Epoch) Advance(to EpochState, now time.Time) (bool, error) {
	if e.State == to {
		return false, nil
	}

	if !edgeAdmitted(epochStateTransitions, e.State, to) {
		return false, forbidden(e.State, to)
	}

	e.State = to
	e.UpdatedAt = now

	return true, nil
}

// Activate marks the share a certificate stands over as the epoch's active
// material. The table admits the move from pending only: uncertain or partial
// material is quarantined and never activated, and an already active share is
// answered as a no-op by the service rather than rewritten here.
func (m *Material) Activate(now time.Time) error {
	if !edgeAdmitted(materialStateTransitions, m.State, MaterialStateActive) {
		return forbidden(m.State, MaterialStateActive)
	}

	m.State = MaterialStateActive
	m.UpdatedAt = now

	return nil
}

// Active reports whether the account's certificate stands and the projection
// may be read as usable. The closure path refuses to close an active account,
// the activation path no-ops on one, and the announcement path refuses an
// intent that names an account no certificate ever activated.
func (s State) Active() bool { return s == StateActive }

// Running reports whether the attempt's native work may be live in this
// process right now. The ceremony Begin path answers a running row as already
// started rather than restamping it.
func (s AttemptState) Running() bool { return s == AttemptStateRunning }

// Succeeded reports whether the attempt stored its outcome. The signing
// settlement answers a succeeded attempt from its stored response.
func (s AttemptState) Succeeded() bool { return s == AttemptStateSucceeded }

// Active reports whether the share is the epoch's standing material, the
// state a certificate wrote. The certificate path answers an active share as
// already activated.
func (s MaterialState) Active() bool { return s == MaterialStateActive }

// Activatable reports whether a certificate may activate the share: pending
// is the one state still waiting for one, and the certificate path refuses to
// activate anything else.
func (s MaterialState) Activatable() bool { return s == MaterialStatePending }

// UsableFor reports whether an attempt of this kind may open a share in this
// state.
//
// quarantined, retired and abandoned are refused for every kind: uncertain,
// partial or superseded key material is never used again, and an abandoned
// share is one no epoch will ever activate. On top of that a signing attempt
// requires active, which is the state the account certificate writes -- so no
// transaction is ever signed under a key whose account was never published. A
// DKG attempt reaches the check only for an epoch it is generating, and the
// activation self-test is what turns pending into active, so both admit
// anything the first rule leaves.
func (s MaterialState) UsableFor(kind AttemptKind) bool {
	if s == MaterialStateQuarantined || s == MaterialStateRetired || s == MaterialStateAbandoned {
		return false
	}

	if kind == AttemptKindSigning {
		return s == MaterialStateActive
	}

	return true
}
