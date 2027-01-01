package announcementresponder

import (
	"context"
	"errors"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/vilna-io/vks-signer/internal/domain/account"
	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/mpc"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/domain/secret"
	transactiondomain "github.com/vilna-io/vks-signer/internal/domain/transaction"
	"github.com/vilna-io/vks-signer/internal/errorz"
)

// ErrJobBusy marks Relay.Open's refusal of a second registration for one
// attempt id already running in this process. Exported because Relay.Open
// answers it to callers outside this file, and classifyExecution below reads
// it back the same way any other caller would: by identity, not by package
// visibility.
var ErrJobBusy = errors.New("this attempt is already running in this process")

// ErrRelayStopped marks Relay.Open's refusal to register a new native
// attempt once the shutdown sequence has already begun: Relay.Stop sets the
// flag Open reads, called from Worker.AbortNativeAttempts BEFORE it sweeps
// the registry (service.go), not from Relay.AbortNativeAttempts itself --
// that method is polled repeatedly by this package's own live tests, and
// folding the flag into it would make the first such poll refuse every
// future Open for the rest of the process (Relay.Stop's own doc). Exported
// and read back by classifyExecution for the same reason ErrJobBusy is.
var ErrRelayStopped = errors.New("this process is shutting down and refuses to start a new native attempt")

// ErrNoHubSession marks Relay.Directory's refusal to resolve an attempt's
// participants while no Hub session is attached to this process: an ordinary
// disconnect (and the reconnect backoff that follows it) empties Relay.link,
// and there is no Hub to ask until a session reattaches it. This is not a
// verdict about the attempt itself -- resolve is called before Open, outside
// the run's own protected lifetime (roster.go), so nothing native has even
// started yet. Exported and read back by classifyExecution for the same
// reason ErrJobBusy and ErrRelayStopped are.
var ErrNoHubSession = errors.New("no Hub session is attached to resolve this attempt's participants")

// ErrAttemptRowSettled refuses a run whose row is no longer pending or running.
// Another reaction may settle the row between admission and registration. Check
// the row outside the relay lock so database IO does not block envelope delivery.
// Leave the completed outcome intact rather than recording a second refusal.
var ErrAttemptRowSettled = errors.New("this attempt's row is no longer pending or running")

// terminalWriteTimeout bounds the write that commits an attempt's outcome,
// win or lose: refuseExecution's and endAttempt's failure, and
// runDKGAttempt's, runActivation's and runSigning's success. All five run
// under their own context for the reason the drain sequence already does
// (supervisor.go runDrainStep): the context a run finished or failed under
// is usually the one that just ended it, and a row that is not written is
// a run both sides go on believing is live -- a successful one no less than
// a failed one.
const terminalWriteTimeout = 10 * time.Second

// terminalContext detaches ctx -- the session a dropped stream cancels --
// from the write that commits a run's outcome, and bounds that write at
// terminalWriteTimeout instead: the one construction all five call sites
// named in that constant's own doc share, rather than five copies of it.
func terminalContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), terminalWriteTimeout)
}

// releaseAttempt frees the execution's registry reservation after outcome handling.
// Callers defer it immediately after execution returns, covering success, failure
// and panic paths. A failure before registration has no release callback.
//
// Repeatable storage failures can also happen after registration, during sealing
// or attestation. Those paths still require release; error classification alone
// cannot determine whether a registry slot exists.
func releaseAttempt(release func()) {
	if release != nil {
		release()
	}
}

// An attempt-terminal condition has two sources and ONE consequence, and this
// file is where they meet: whatever ended the attempt, the native computation
// stops, its volatile state is destroyed, and the row records the node's own
// failure (account.AttemptFailure), from which the answer the hub hears is
// derived (answers.go).
//
// The two sources are the refusal this node produced about a live attempt and
// the failure of the native work itself. Leaving either out is what leaves a
// RUNNING row the hub re-announces until its deadline.

// terminalOutcome is what one attempt-terminal condition means to the row:
// the state to record and the failure to record it under.
type terminalOutcome struct {
	state   account.AttemptState
	failure account.AttemptFailure
}

// nativeStateLost is the outcome of a run whose live state this node
// destroyed: no process can resume it.
func nativeStateLost() terminalOutcome {
	return terminalOutcome{state: account.AttemptStateNativeStateLost, failure: account.AttemptFailureNativeStateLost}
}

// failed is the outcome of a run that ended under failure.
func failed(failure account.AttemptFailure) terminalOutcome {
	return terminalOutcome{state: account.AttemptStateFailed, failure: failure}
}

// classifyExecution converts a native execution failure into the failure the
// row records. An untrusted roster is roster_untrusted, a run of a version the
// node has left is version_left and a key that does not match is
// public_key_mismatch; work this node can never do -- an unsupported suite,
// manifest or material, an invalid access rule or intent -- and a run the
// library itself failed is library_failed. Every other completed native
// failure is native_state_lost.
//
// Leave the row unchanged when execution has not produced a terminal outcome:
//   - ErrJobBusy: the same attempt already runs locally.
//   - ErrRelayStopped: shutdown rejected registration; restart will reconcile.
//   - StorageFailure: a failed read does not prove material is permanently bad.
//   - ErrNoHubSession: participant discovery has no attached session.
//   - ErrDirectoryUnreachable: discovery did not obtain a response.
//   - ErrAttemptRowSettled: another reaction already persisted the outcome.
//
// Use domain sentinels rather than importing concrete infrastructure adapters.
func classifyExecution(cause error) (terminalOutcome, bool) {
	if leavesLive(cause) {
		//nolint:exhaustruct_v5 // left live on purpose; the caller leaves the control due.
		return terminalOutcome{}, false
	}

	switch {
	case errors.Is(cause, pairing.ErrRosterUntrusted):
		return failed(account.AttemptFailureRosterUntrusted), true
	case errors.Is(cause, mpc.ErrVersionLeft):
		return failed(account.AttemptFailureVersionLeft), true
	case errors.Is(cause, mpc.ErrPublicKeyMismatch):
		return failed(account.AttemptFailurePublicKeyMismatch), true
	case transactiondomain.InvalidIntent(cause), unrunnable(cause):
		return failed(account.AttemptFailureLibraryFailed), true
	default:
		return nativeStateLost(), true
	}
}

// leavesLive reports whether a failure leaves the attempt as it is: the list
// classifyExecution's own doc gives.
func leavesLive(cause error) bool {
	return errors.Is(cause, ErrJobBusy) || errors.Is(cause, ErrRelayStopped) ||
		errors.Is(cause, errorz.StorageFailure) || errors.Is(cause, ErrNoHubSession) ||
		errors.Is(cause, pairing.ErrDirectoryUnreachable) || errors.Is(cause, ErrAttemptRowSettled)
}

// unrunnable reports whether a failure describes work this node can never
// do, rather than work whose native state was lost.
//
// A fixed set of checks rather than a switch over the whole vocabulary: what
// belongs here is the small set of permanent local refusals, and every other
// cause -- present or added later -- is treated as a lost computation.
func unrunnable(cause error) bool {
	return errors.Is(cause, transactiondomain.ErrUnsupportedProtocol) ||
		errors.Is(cause, mpc.ErrSuiteUnsupported) ||
		errors.Is(cause, mpc.ErrManifestMismatch) ||
		errors.Is(cause, mpc.ErrMaterialUnusable) ||
		errors.Is(cause, mpc.ErrAccessRuleInvalid) ||
		errors.Is(cause, mpc.ErrLibraryFailed) ||
		errors.Is(cause, secret.ErrSealedShapeInvalid) ||
		errors.Is(cause, errorz.CeremonyAttestationInvalid)
}

// endAttempt ends one attempt this process is running: the native computation
// is aborted, its volatile state destroyed, and the row moved terminal in one
// transaction through the service that owns its kind.
//
// An attempt this process is NOT running is left alone, and that is not a
// silent failure: the row is already terminal, or it belongs to another
// process's lifetime, and either way there is nothing here to end.
func (w *Worker) endAttempt(ctx context.Context, attemptID ids.AttemptID, outcome terminalOutcome) error {
	aborted := w.relay.Abort(attemptID)
	if aborted == nil {
		return nil
	}

	log.Warn().Str("attempt_id", attemptID.String()).Str("failure", outcome.failure.String()).
		Msg("ending a live native attempt")

	// Abort removes the registry entry, but the original execution may still
	// be recording its outcome. Fail and Succeed serialize on the same row:
	// the first terminal write wins and the other reads that outcome without
	// replacing it. Use a bounded context independent of the dropped session.
	writeCtx, cancel := terminalContext(ctx)
	defer cancel()

	_, err := w.failNative(writeCtx, rowOf(aborted), outcome.state, outcome.failure)

	return err
}

// refuseExecution answers a failure of the native work: the row goes terminal
// with the node's failure, and the hub is told the verdict that failure earns.
//
// Without it a roster mismatch, an unrunnable manifest or a native failure
// would leave a RUNNING row and an unanswered control -- which the hub
// re-announces every reconciliation pass, running the whole ceremony again
// until the deadline, while the operator sees one log line.
//
// The caller owns the registry reservation and defers its release. An unclassified
// failure leaves the row untouched; a classified failure records a terminal
// outcome. Both paths release only after this method finishes.
func (w *Worker) refuseExecution(
	ctx context.Context,
	attempt *account.Attempt,
	control announcement,
	cause error,
) (*pairing.SignerFrame, error) {
	outcome, classified := classifyExecution(cause)
	if !classified {
		// No terminal write is coming for this failure -- the row is left
		// exactly as Begin left it (classifyExecution's own doc). A key
		// generation's next announcement runs it again; a change run and a
		// self-test of one are not run again and end at their deadline
		// (repeatRun). Nothing to release here
		// either: the caller's own defer (releaseAttempt's doc) already
		// covers this branch, at the moment it returns, and does so whether
		// this cause carries a registration to free or not.
		return nil, cause
	}

	log.Warn().Err(cause).Str("attempt_id", attempt.AttemptID.String()).
		Str("failure", outcome.failure.String()).Msg("the native work of an attempt failed")

	writeCtx, cancel := terminalContext(ctx)
	defer cancel()

	// The WRITE is what decides whether there is anything to say, and it says
	// so from inside the transaction that took the row's lock. Reading the row
	// first and answering on what it showed would leave the window this whole
	// method exists to close: a refusal this node sent about the same attempt,
	// or a shutdown, can commit between that read and this write, and the hub
	// would then be told two different stories about one attempt.
	recorded, err := w.failNative(writeCtx, attemptRow{attemptID: attempt.AttemptID, kind: attempt.Kind},
		outcome.state, outcome.failure)
	if err != nil {
		return nil, err
	}

	if !recorded {
		// Something already ended it, and that answer went out with its own
		// failure. One answer per attempt end.
		return nil, nil //nolint:nilnil // already terminal, already answered.
	}

	return answerFrame(control.subject, failureVerdict(outcome.failure, frameOf(attempt))), nil
}
