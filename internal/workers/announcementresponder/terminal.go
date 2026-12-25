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

// An attempt-terminal condition has three sources and ONE consequence, and
// this file is where they meet: whatever ended the attempt, the native
// computation stops, its volatile state is destroyed, and the row records the
// reason with the V1 code's own spelling.
//
// The three sources are the refusal this signer produced about a live attempt,
// the refusal the Hub reported about one, and the failure of the native work
// itself. Leaving any of them out is what leaves a RUNNING row the Hub
// re-announces until its deadline.

// terminalOutcome is what one attempt-terminal condition means to the row and
// to the Hub: the state to record, the reason to record it under, and the code
// the Hub is told.
type terminalOutcome struct {
	state  account.AttemptState
	reason string
	code   pairing.ErrorCode
}

// terminalFor maps a protocol terminal code to durable attempt state.
// Only ATTEMPT_EXPIRED and NATIVE_STATE_LOST permit replacement; security and
// protocol failures must not silently fall back to a remintable state.
//
//nolint:exhaustive // the default arm is the answer for every non-terminal code.
func terminalFor(code pairing.ErrorCode) (terminalOutcome, bool) {
	switch code {
	case pairing.ErrorAttemptExpired:
		return terminalOutcome{
			state: account.AttemptStateExpired, reason: account.ReasonAttemptExpired, code: code,
		}, true
	case pairing.ErrorNativeStateLost:
		return terminalOutcome{
			state: account.AttemptStateNativeStateLost, reason: account.ReasonNativeStateLost, code: code,
		}, true
	case pairing.ErrorEnvelopeReplay, pairing.ErrorInvalidEnvelope,
		pairing.ErrorPublicKeyMismatch, pairing.ErrorStaleAttempt, pairing.ErrorIntentInvalid:
		// Every one of these is a failure the Hub may not remint from, and the
		// row records the code's own spelling so the frame and the row say the
		// same word.
		return terminalOutcome{state: account.AttemptStateFailed, reason: code.String(), code: code}, true
	default:
		//nolint:exhaustruct_v5 // not an attempt-terminal code: the caller does nothing.
		return terminalOutcome{}, false
	}
}

// classifyExecution converts native execution outcomes into persisted terminal
// reasons and relay replies. Identity/key mismatches become PUBLIC_KEY_MISMATCH;
// permanently invalid intent bytes become INTENT_INVALID. Unsupported manifest,
// suite or material becomes attempt-terminal STALE_ATTEMPT, never the
// session-terminal UNSUPPORTED_PROTOCOL. Other completed native failures become
// NATIVE_STATE_LOST, permitting replacement within the parent's window.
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
// Permanent manifest/material shape failures have their own classifications
// and must not be mistaken for transient storage failures.
func classifyExecution(cause error) (terminalOutcome, bool) {
	if errors.Is(cause, ErrJobBusy) || errors.Is(cause, ErrRelayStopped) ||
		errors.Is(cause, errorz.StorageFailure) || errors.Is(cause, ErrNoHubSession) ||
		errors.Is(cause, pairing.ErrDirectoryUnreachable) || errors.Is(cause, ErrAttemptRowSettled) {
		//nolint:exhaustruct_v5 // left live on purpose; the caller leaves the control due.
		return terminalOutcome{}, false
	}

	if errors.Is(cause, errorz.CeremonyPublicKeyMismatch) {
		return terminalFor(pairing.ErrorPublicKeyMismatch)
	}

	// Before stale(): the invalid-intent class is more specific than the
	// general "work this signer can never do", and the wire code says so.
	// The class is the domain's, judged by the one predicate the announce
	// path and the relay resolver also run: the attempt that met such an
	// intent is over for good -- the intent is immutable -- and the wire code
	// is the one that says the INTENT, not the signer, failed.
	if transactiondomain.InvalidIntent(cause) {
		return terminalFor(pairing.ErrorIntentInvalid)
	}

	if stale(cause) {
		return terminalFor(pairing.ErrorStaleAttempt)
	}

	return terminalFor(pairing.ErrorNativeStateLost)
}

// stale reports whether a failure describes work this signer can never do,
// rather than work whose native state was lost. The invalid-intent class is
// judged beside it (transaction.InvalidIntent) rather than here, because the
// two answer with different wire codes.
//
// A fixed set of checks rather than a switch over the whole vocabulary: what
// belongs here is the small set of permanent local refusals, and every other
// cause — present or added later — is treated as a lost computation, which is
// the answer that lets the Hub try again rather than the one that ends the
// work for good.
func stale(cause error) bool {
	return errors.Is(cause, transactiondomain.ErrUnsupportedProtocol) ||
		errors.Is(cause, mpc.ErrSuiteUnsupported) ||
		errors.Is(cause, mpc.ErrManifestMismatch) ||
		errors.Is(cause, mpc.ErrMaterialUnusable) ||
		errors.Is(cause, mpc.ErrAccessRuleInvalid) ||
		errors.Is(cause, secret.ErrSealedShapeInvalid) ||
		errors.Is(cause, errorz.CeremonyAttestationInvalid)
}

// terminate ends one attempt this process is running: the native computation
// is aborted, its volatile state destroyed, and the row moved terminal in one
// transaction through the service that owns its kind.
//
// An attempt this process is NOT running is left alone, and that is not a
// silent failure: the row is already terminal, or it belongs to another
// process's lifetime, and either way there is nothing here to end.
// It reports two things the caller acts on: whether a live attempt of this
// process was ended at all, and whether THIS call is the one that recorded the
// terminal transition. The second is what keeps one attempt to one
// attempt-terminal frame — the caller that lost the race has nothing left to
// say, because the winner already said it with the reason the row now holds.
func (w *Worker) endAttempt(
	ctx context.Context, attemptID ids.AttemptID, outcome terminalOutcome,
) (localEnd, error) {
	var none localEnd

	aborted := w.relay.Abort(attemptID)
	if aborted == nil {
		return none, nil
	}

	log.Warn().Str("attempt_id", attemptID.String()).Str("reason", outcome.reason).
		Msg("ending a live native attempt")

	// Abort removes the registry entry, but the original execution may still
	// be recording its outcome. Fail and Succeed serialize on the same row:
	// the first terminal write wins and the other reads that outcome without
	// replacing it. Use a bounded context independent of the dropped session.
	writeCtx, cancel := terminalContext(ctx)
	defer cancel()

	recorded, err := w.failNative(writeCtx, rowOf(aborted), outcome.state, outcome.reason)
	if err != nil {
		return none, err
	}

	//nolint:exhaustruct_v5 // terminal is the caller's: this half knows the registry, not the vocabulary.
	return localEnd{ended: true, recorded: recorded, code: outcome.code}, nil
}

// refuseExecution answers a failure of the native work: the row goes terminal
// with the exact reason, and the Hub is told with the code whose action the V1
// table fixes.
//
// Without it a roster mismatch, an unrunnable manifest or a native failure
// would leave a RUNNING row and an unanswered control — which the Hub
// re-announces every reconciliation pass, running the whole ceremony again
// until the deadline, while the operator sees one log line.
//
// The caller owns the registry reservation and defers its release. An unclassified
// failure leaves the row untouched; a classified failure records a terminal
// outcome, through the self-tests of transfer tries for one of a try (ofTry).
// Both paths release only after this method finishes.
func (w *Worker) refuseExecution(
	ctx context.Context,
	attempt *account.Attempt,
	control announcement,
	cause error,
	ofTry bool,
) (*pairing.SignerFrame, error) {
	outcome, classified := classifyExecution(cause)
	if !classified {
		// No terminal write is coming for this failure — the row is left
		// exactly as Begin left it, for the Hub's next announcement to run
		// again (classifyExecution's own doc). Nothing to release here
		// either: the caller's own defer (releaseAttempt's doc) already
		// covers this branch, at the moment it returns, and does so whether
		// this cause carries a registration to free or not.
		return nil, cause
	}

	log.Warn().Err(cause).Str("attempt_id", attempt.AttemptID.String()).
		Str("code", outcome.code.String()).Msg("the native work of an attempt failed")

	writeCtx, cancel := terminalContext(ctx)
	defer cancel()

	// The WRITE is what decides whether there is anything to say, and it says
	// so from inside the transaction that took the row's lock. Reading the row
	// first and answering on what it showed would leave the window this whole
	// method exists to close: a refusal this signer sent about the same
	// attempt, or a shutdown, can commit between that read and this write, and
	// the Hub would then be told two different stories about one attempt.
	recorded, err := w.failNative(writeCtx, attemptRow{attemptID: attempt.AttemptID, kind: attempt.Kind, ofTry: ofTry},
		outcome.state, outcome.reason)
	if err != nil {
		return nil, err
	}

	if !recorded {
		// Something already ended it, and that answer went out with its own
		// reason. One attempt-terminal frame per attempt.
		return nil, nil //nolint:nilnil // already terminal, already answered.
	}

	return refuse(outcome.code, "the native work of this attempt did not finish", control), nil
}
