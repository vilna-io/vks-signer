package account

import (
	"bytes"
	"errors"
	"math"
	"time"

	"github.com/gokern/null"
	"github.com/gokern/transition"
	"github.com/gokern/werr/v2"
	"github.com/vilna-io/vks-core/artifacts"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
)

// Transition tables describe moves performed by entity commands. Bulk
// repository transitions are documented separately because they change stored
// state without invoking an entity command.

// stateTransitions is the account's table. A certificate activation
// publishes the projection (provisioning -> active), the Hub's AccountClosed
// control retires the account (provisioning -> failed), and the switch to a
// later certificate of the account makes a provisioning or failed row active
// (provisioning -> active, failed -> active). active is an end in the table:
// the closure path refuses an active account, and the switch checks its own
// rule for an active row, a greater key epoch, instead of asking the table.
// Activate takes a provisioning row only and Close answers a failed one as
// already terminal. Every declared state is a key; nil means no outgoing
// edges.
var stateTransitions = transition.New(map[State][]State{
	StateActive:       nil,
	StateFailed:       {StateActive},
	StateProvisioning: {StateActive, StateFailed},
})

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
var attemptStateTransitions = transition.New(map[AttemptState][]AttemptState{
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
})

// epochStateTransitions is the epoch's table. It holds the ceremony walk,
// preparing -> material_pending -> attested -> self_tested -> active,
// forward only, with skips admitted (a DKG outcome walks straight to
// attested), and the switch's retirement of an active epoch (active ->
// retired) when the account moves to a later key epoch. retired, failed and
// quarantined carry no rank on purpose -- they are ends rather than steps,
// and no ceremony outcome may write one: Advance refuses retired, which only
// Retire writes.
//
// The other terminal-ward edges the database sees are written by bulk
// repository statements, not by an entity command: AccountEpochClose moves
// the four open states to failed on account closure and on the switch of a
// provisioning account (an active epoch is deliberately left alone), and
// AccountEpochQuarantineWithQuarantinedMaterial moves them to quarantined
// after a restart destroyed the share's native state.
var epochStateTransitions = transition.New(map[EpochState][]EpochState{
	EpochStatePreparing: {
		EpochStateMaterialPending, EpochStateAttested, EpochStateSelfTested, EpochStateActive,
	},
	EpochStateMaterialPending: {EpochStateAttested, EpochStateSelfTested, EpochStateActive},
	EpochStateAttested:        {EpochStateSelfTested, EpochStateActive},
	EpochStateSelfTested:      {EpochStateActive},
	EpochStateActive:          {EpochStateRetired},
	EpochStateRetired:         nil,
	EpochStateFailed:          nil,
	EpochStateQuarantined:     nil,
})

// materialStateTransitions defines allowed material states. Activate and
// Retire are entity commands: a certificate activates a pending share, and
// the switch to a later key epoch retires the active one (active ->
// retired). Repository bulk updates abandon material on account closure and
// on the switch of a provisioning account, or quarantine pending shares
// after lost native state. Abandoned and retired material is retained, not
// deleted.
var materialStateTransitions = transition.New(map[MaterialState][]MaterialState{
	MaterialStatePending:     {MaterialStateActive},
	MaterialStateActive:      {MaterialStateRetired},
	MaterialStateRetired:     nil,
	MaterialStateQuarantined: nil,
	MaterialStateAbandoned:   nil,
})

// allow asks the table whether the move is declared. The refusal carries both
// states and matches transition.ErrForbidden.
func (a *Account) allow(to State) error {
	return werr.Wrap(stateTransitions.Check(a.State, to))
}

func (a *Attempt) allow(to AttemptState) error {
	return werr.Wrap(attemptStateTransitions.Check(a.State, to))
}

func (e *Epoch) allow(to EpochState) error {
	return werr.Wrap(epochStateTransitions.Check(e.State, to))
}

func (m *Material) allow(to MaterialState) error {
	return werr.Wrap(materialStateTransitions.Check(m.State, to))
}

// Activate publishes a certificate activation: the account leaves
// provisioning and the projection gains the key epoch, public key and address
// the certificate carries. The active projection is denormalized onto this
// row on purpose, so the activation writes it here and not beside it; a stale
// failure code is cleared, because a certificate is a statement the account
// is alive.
//
// It admits the move from provisioning only, by its own check, since the
// table leads a failed row to active as well for the switch. The service
// answers an already-active account as a no-op and refuses a terminal one
// before asking; the method enforces the same shape so no second caller can
// bypass it.
func (a *Account) Activate(
	keyEpoch int64, certificateHash, address string, publicKey []byte, now time.Time,
) error {
	// The table also leads from failed to active, which only the switch
	// takes; an activation publishes the first certificate of a row that is
	// still provisioning.
	if a.State != StateProvisioning {
		return werr.Wrap(&transition.Error[State]{From: a.State, To: StateActive})
	}

	err := a.allow(StateActive)
	if err != nil {
		return err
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

// Projection is the state of a final certificate of an account, as the switch
// writes it onto the account row: the vault and the account manifest of the
// state, its public key and address, and the certificate's hash in the
// sha256:-prefixed form account_certificates.certificate_hash holds, which
// the row's composite reference to its certificate compares with.
type Projection struct {
	VaultID         ids.VaultID
	Manifest        artifacts.AccountManifest
	PublicKey       []byte
	Address         string
	CertificateHash string
}

// Switch makes a later certificate of the account its active state: the row
// takes the state's key epoch, manifest, key, address and certificate, and
// loses a failure code, since a final certificate the node holds a share of
// is a statement that the account is alive.
//
// The row's vault, address format and suite are columns the signer process
// cannot update, so a state of another vault, address format or suite, or of
// another account, is refused. The switch takes a key epoch of 1 or more
// that a row's key_epoch column can hold, whatever the row's state. An
// active row moves only to a greater key epoch: the rule is checked here
// rather than in the table, which keeps active an end for every other
// command. A failed or provisioning row is asked of the table, which leads
// both to active.
func (a *Account) Switch(to Projection, now time.Time) error {
	switch {
	case ids.AccountID(to.Manifest.AccountID) != a.AccountID:
		return werr.Wrapf(ErrSwitchRefused, "the state is of account %s, not %s", to.Manifest.AccountID, a.AccountID)
	case to.VaultID != a.VaultID:
		return werr.Wrapf(ErrSwitchRefused, "the state is of vault %s, not %s", to.VaultID, a.VaultID)
	case to.Manifest.AddressFormat != a.AddressFormat:
		return werr.Wrapf(ErrSwitchRefused, "the state is of address format %s, not %s",
			to.Manifest.AddressFormat, a.AddressFormat)
	case to.Manifest.Suite != a.Suite:
		return werr.Wrapf(ErrSwitchRefused, "the state is of suite %s, not %s", to.Manifest.Suite, a.Suite)
	}

	if to.Manifest.KeyEpoch == 0 || to.Manifest.KeyEpoch > math.MaxInt64 {
		return werr.Wrapf(ErrSwitchRefused, "the switch does not take key epoch %d", to.Manifest.KeyEpoch)
	}

	if a.State == StateActive {
		if a.KeyEpoch >= int64(to.Manifest.KeyEpoch) {
			return werr.Wrapf(ErrSwitchRefused, "an active account at key epoch %d does not move to key epoch %d",
				a.KeyEpoch, to.Manifest.KeyEpoch)
		}
	} else {
		err := a.allow(StateActive)
		if err != nil {
			return err
		}
	}

	a.State = StateActive
	a.KeyEpoch = int64(to.Manifest.KeyEpoch)
	a.Manifest = to.Manifest
	a.AccountManifestHash = ManifestHash(to.Manifest)
	a.PublicKey = bytes.Clone(to.PublicKey)
	a.Address = null.From(to.Address)
	a.ActiveCertificateHash = null.From(to.CertificateHash)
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
	err := a.allow(StateFailed)
	if err != nil {
		return err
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
	err := a.allow(AttemptStateRunning)
	if err != nil {
		return err
	}

	a.State = AttemptStateRunning
	a.StartedAt = null.From(now)
	a.UpdatedAt = now

	return nil
}

// Succeed records an attempt's terminal success. A non-nil response stores
// the exact bytes and their hash; a nil one records a participation -- a
// quorum member that finished its part without producing the result, the
// shape ceremony_attempts_lifecycle_shape_check admits for exactly this
// participant.
//
// The start instant is backfilled when the row never got one; the schema's
// lifecycle check requires a start for this terminal shape.
func (a *Attempt) Succeed(response []byte, responseHash string, now time.Time) error {
	err := a.allow(AttemptStateSucceeded)
	if err != nil {
		return err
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
// stores as its error code. The reason is this node's own word; the answer the
// hub hears is derived from it, never the other way round.
//
// The start instant is backfilled when the row never got one; the schema's
// lifecycle check requires a start for this terminal shape.
func (a *Attempt) Fail(failure AttemptFailure, now time.Time) error {
	if !failure.IsValid() {
		return werr.Wrapf(ErrReasonMismatch, "%q is not an attempt failure", failure)
	}

	err := a.allow(AttemptStateFailed)
	if err != nil {
		return err
	}

	a.State = AttemptStateFailed
	a.ErrorCode = null.From(failure.String())
	a.backfillStartedAt(now)
	a.EndedAt = null.From(now)
	a.UpdatedAt = now

	return nil
}

// Expire records that the deadline both sides agreed on has passed, under the
// failure deadline_passed, one of the three Attempt.Remintable reads.
//
// The start instant is deliberately not invented: an attempt that expired
// before it ever started has none, and the schema's lifecycle check does not
// ask one for this shape.
func (a *Attempt) Expire(now time.Time) error {
	err := a.allow(AttemptStateExpired)
	if err != nil {
		return err
	}

	a.State = AttemptStateExpired
	a.ErrorCode = null.From(AttemptFailureDeadlinePassed.String())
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
	err := a.allow(AttemptStateNativeStateLost)
	if err != nil {
		return err
	}

	a.State = AttemptStateNativeStateLost
	a.ErrorCode = null.From(AttemptFailureNativeStateLost.String())
	a.backfillStartedAt(now)
	a.EndedAt = null.From(now)
	a.UpdatedAt = now

	return nil
}

// Terminate records the terminal shape a worker's classification produced,
// through the command that owns it: Expire pins deadline_passed and invents
// no start instant, LoseNativeState pins its own reason, and anything else is
// a failure under the code it was given.
//
// The mapping lives here rather than beside each caller because two callers
// record the same terminal table -- the ceremony attempt's and the signing
// attempt's -- and a state that meant deadline_passed on one path and a
// verbatim code on the other would tell the Hub two stories about one
// vocabulary. A live state has no arm of its own: the worker's table never
// produces one, and Fail's own row in the transition table decides what a
// state that reaches the default may do.
//
// The two pinned shapes REFUSE a reason other than their own instead of
// dropping it. Their reason is not a diagnostic the command is free to
// improve on: Remintable reads those exact spellings, so a caller that
// asked for expired under some other word was asking for a row this command
// cannot write, and answering it with a row it did not ask for is how the two
// callers end up telling different stories after all. Every caller in this
// build takes its pair from one table (workers/announcementresponder's
// terminal.go), so the refusal names a wiring mistake, not a condition.
//
//nolint:exhaustive // the three terminal shapes are the whole mapping; live states have no arm here.
func (a *Attempt) Terminate(state AttemptState, failure AttemptFailure, now time.Time) error {
	switch state {
	case AttemptStateExpired:
		if failure != AttemptFailureDeadlinePassed {
			return mismatchedReason(state, failure, AttemptFailureDeadlinePassed)
		}

		return a.Expire(now)
	case AttemptStateNativeStateLost:
		if failure != AttemptFailureNativeStateLost {
			return mismatchedReason(state, failure, AttemptFailureNativeStateLost)
		}

		return a.LoseNativeState(now)
	default:
		return a.Fail(failure, now)
	}
}

// ErrReasonMismatch reports a terminal state asked for under a reason that is
// not the one that state records.
var ErrReasonMismatch = errors.New("terminal reason is not the one this state records")

func mismatchedReason(state AttemptState, given, pinned AttemptFailure) error {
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
// It admits forward moves between ranked states only. retired, failed and
// quarantined are ends written by the paths that own them (Retire, which the
// switch calls, and the account closure and the quarantine sweep, both bulk
// statements named in the table's comment), and no ceremony outcome may
// write or undo one: the table's active -> retired edge is refused here.
func (e *Epoch) Advance(to EpochState, now time.Time) (bool, error) {
	if e.State == to {
		return false, nil
	}

	if to == EpochStateRetired {
		return false, werr.Wrap(&transition.Error[EpochState]{From: e.State, To: to})
	}

	err := e.allow(to)
	if err != nil {
		return false, err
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
	err := m.allow(MaterialStateActive)
	if err != nil {
		return err
	}

	m.State = MaterialStateActive
	m.UpdatedAt = now

	return nil
}

// Retire records that a later key epoch of the account superseded this one:
// the switch retires the active epoch before it activates the next. The
// table admits the move from active only.
func (e *Epoch) Retire(now time.Time) error {
	err := e.allow(EpochStateRetired)
	if err != nil {
		return err
	}

	e.State = EpochStateRetired
	e.UpdatedAt = now

	return nil
}

// Retire records that the material of a later key epoch superseded this
// share: the switch retires the active material before it stores the next.
// A retired share is kept, never deleted, and never opened again. The table
// admits the move from active only.
func (m *Material) Retire(now time.Time) error {
	err := m.allow(MaterialStateRetired)
	if err != nil {
		return err
	}

	m.State = MaterialStateRetired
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
