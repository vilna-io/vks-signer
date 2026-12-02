package announcement_responder

import (
	"context"
	"errors"
	"sync"

	"github.com/gokern/panics"

	"github.com/vilna-io/vks-signer/internal/domain/pairing"
)

// errRunnerStopped marks submit's refusal to start a new goroutine once
// awaitIdle has already begun. announce (strands.go) reacts to it exactly as
// it does to an ordinary reaction failure: logged, left due on the Hub.
var errRunnerStopped = errors.New("this process is shutting down and refuses to submit a new control reaction")

// ceremonyRunner owns control reactions independently of relay sessions.
// A native ceremony may outlive its initiating session, so session goroutines
// must not wait for it. The runner tracks work for process shutdown.
//
// This runner adds no concurrency limit. Session dispatch and domain admission
// own those limits; Relay.Open rejects duplicate attempts across reconnects.
type ceremonyRunner struct {
	// ctx is shared by every submitted call's early phase — reading identity,
	// starting the admission transaction, beginning the ceremony row — right
	// up to the point each one reaches Relay.Open, which hands the call its
	// OWN detached context from there. It is cancelled once, at shutdown
	// (awaitIdle), not per call: nothing before Relay.Open needs to survive a
	// process that is already going down, and everything after it is already
	// governed by the attempt's own lease.
	ctx    context.Context //nolint:containedctx // the runner's own process-lifetime context, not a request's.
	cancel context.CancelFunc

	// mu guards stopped, and exists for exactly one reason: sync.WaitGroup's
	// own doc carries a caveat this type would otherwise fall straight into
	// — "calls with a positive delta that start when the counter is zero
	// must happen before a Wait" — and nothing about ctx being cancelled
	// stops a control strand already past its own ctx.Done() check from
	// calling submit a moment later. Checking stopped and calling wg.Go (or
	// not) has to be one atomic step relative to awaitIdle setting stopped
	// and calling wg.Wait, or a submit that loses the race adds to a count
	// awaitIdle already observed as zero — the exact shape a submitted-count
	// race detector run should catch, and one round of this fix did.
	mu      sync.Mutex
	stopped bool
	wg      sync.WaitGroup

	// fatal is how a panic caught on an ORPHANED call — one whose submitter
	// already gave up, so nothing is left to return it as this session's own
	// error — still ends the process through the supervisor's own sequence
	// (Supervisor.reportFatal) rather than being lost in an abandoned
	// channel. A submitter still waiting needs none of this: it receives the
	// same caught error over the channel submit returns, and returns it
	// exactly as this package always has (strands.go).
	fatal func(error)
}

// newCeremonyRunner builds a runner whose shared context is a fresh,
// detached one — not derived from anything a session or a request owns —
// and wires fatal, the callback a caught panic on an orphaned call reports
// through.
func newCeremonyRunner(fatal func(error)) *ceremonyRunner {
	ctx, cancel := context.WithCancel(context.Background())

	return &ceremonyRunner{
		ctx: ctx, cancel: cancel,
		mu: sync.Mutex{}, stopped: false, wg: sync.WaitGroup{},
		fatal: fatal,
	}
}

// runnerOutcome is what a submitted call reports back: the ordinary result
// ControlReactions.Announce would have returned, OR — mutually exclusive with
// it — a caught panic. The two are kept apart rather than folded into one
// error, because announce (strands.go) reacts to them differently: an
// ordinary err is logged and left due on the Hub exactly as it always has
// been; a caught panic is a defect this process must still die of, through
// the supervisor's own sequence.
type runnerOutcome struct {
	frame  *pairing.SignerFrame
	err    error
	caught error
}

// submit runs fn under the process-lifetime context. Its buffered outcome channel
// cannot block completion after the submitting session disconnects.
// Caught panics always trigger shutdown, even when nobody consumes the outcome.
func (r *ceremonyRunner) submit(
	fn func(context.Context) (*pairing.SignerFrame, error),
) <-chan runnerOutcome {
	out := make(chan runnerOutcome, 1)

	r.mu.Lock()

	if r.stopped {
		r.mu.Unlock()

		// No goroutine, no wg.Go: awaitIdle may already be inside wg.Wait,
		// and adding to the count it is watching now would be the exact
		// ordering sync.WaitGroup's own doc forbids. The submitter reacts to
		// this precisely as it does to an ordinary reaction failure
		// (settleAnnounce, strands.go) — logged, left due — which is also
		// the truth: this process is on its way out regardless, and the
		// control stays due for whichever one restarts to pick back up.
		out <- runnerOutcome{frame: nil, err: errRunnerStopped, caught: nil}

		return out
	}

	r.wg.Go(func() {
		var outcome runnerOutcome

		caught := panics.CatchError(func() error {
			outcome.frame, outcome.err = fn(r.ctx)

			return nil
		})

		if caught != nil {
			outcome = runnerOutcome{frame: nil, err: nil, caught: caught}
		}

		out <- outcome

		// Report every panic: the submitter can disconnect concurrently with
		// delivery. Run shutdown outside this tracked goroutine because it
		// waits for the runner's own WaitGroup; calling inline would deadlock.
		if caught != nil {
			go r.fatal(caught)
		}
	})

	// Unlocked only after wg.Go has run: wg.Go's own Add happens
	// synchronously, inside this call, before it returns — so by this point
	// the count awaitIdle will wait on already reflects this submission, and
	// releasing the lock can never let awaitIdle's stopped-then-Wait step
	// interleave ahead of it.
	r.mu.Unlock()

	return out
}

// awaitIdle stops the runner, cancels the shared context every submitted
// call's early phase runs under, and waits for every one of them to return.
// It has the shape runDrainStep (supervisor.go) already bounds and abandons
// on timeout, so it needs no bound of its own: called as the drain step
// between "aborting native MPC attempts" and "quarantining pending
// material", it is what makes the second see the writes the first's
// cancellation caused the first to finish making, rather than racing them.
//
// stopped is set under the SAME lock submit checks it under, and BEFORE
// cancel and Wait — not after — which is what makes "no submission still in
// flight adds to the count after this Wait already started" true rather
// than merely likely.
func (r *ceremonyRunner) awaitIdle(context.Context) error {
	r.mu.Lock()
	r.stopped = true
	r.mu.Unlock()

	r.cancel()
	r.wg.Wait()

	return nil
}
