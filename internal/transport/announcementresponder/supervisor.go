package announcementresponder

import (
	"context"
	"errors"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/gokern/panics"
	"github.com/gokern/taskgroup"
	"github.com/gokern/watchdog"
	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"

	"github.com/vilna-io/vks-signer/internal/domain/pairing"
)

// Config is every duration and bound the session runtime has. Nothing here is
// discovered at runtime and nothing is a constant buried in a loop: a
// deployment that has to change one changes an environment variable.
type Config struct {
	// PairingPollInterval controls how often an unpaired signer rereads settings.
	// NormativeConfig supplies it in production.
	PairingPollInterval time.Duration
	// HandshakeTimeout bounds the whole hello exchange, from the first read
	// to the signed reply being written.
	HandshakeTimeout time.Duration
	// HeartbeatInterval is how often this signer beats, how often it checks
	// the Hub's silence against the deadline below, and -- since the tick is
	// the only thing a live session wakes on -- how often it re-reads its own
	// name to notice a rename.
	HeartbeatInterval time.Duration
	// HeartbeatTimeout is how long the session tolerates silence from the Hub
	// before treating the connection as dead. A timeout is an ordinary
	// reconnect, never a process failure.
	HeartbeatTimeout time.Duration
	// BackoffInitial and BackoffMax bound the reconnect delay, which is
	// exponential between them and jittered inside each step. It starts over
	// only after a session that lasted at least HeartbeatInterval: a session
	// that ended sooner has not shown the Hub is back.
	BackoffInitial time.Duration
	BackoffMax     time.Duration
	// HubRefusedRetry is how long the supervisor waits before the next
	// connection attempt after the paired Hub refused this build's release
	// with a refusal that verified. The release does not change while the
	// process runs, so retrying at the reconnect pace would only ask again
	// for an answer already given; the slow retry is what notices a Hub
	// whose policy changed.
	HubRefusedRetry time.Duration
	// HubPolicyMinInterval is the least time between the starts of two
	// fetches of the Hub's support policy. A fetch follows each handshake
	// outcome; one that would start sooner after the last is skipped, so a
	// signer reconnecting often does not ask for the policy as often.
	HubPolicyMinInterval time.Duration
	// ControlQueueCapacity bounds queued controls; ControlConcurrency bounds the
	// workers draining them.
	ControlQueueCapacity int
	ControlConcurrency   int
	// MPCQueueCapacity bounds ordered relay ingress drained by the MPC strand.
	MPCQueueCapacity int
	// BackupQueueCapacity bounds the backup frames a session holds for its
	// backup strand, the one being handled included (backupQueue).
	BackupQueueCapacity int
	// BackupKeyPassInterval is how often the backup strand runs a recovery
	// key pass after the one it runs when the session attaches.
	BackupKeyPassInterval time.Duration
	// DrainTimeout bounds every step of the shutdown sequence.
	DrainTimeout time.Duration
}

// Polling cadence, control concurrency and queue capacity are fixed runtime
// bounds, not deployment settings. Tests may override them to exercise timing,
// backpressure and shutdown behavior.
const (
	NormativePairingPollInterval  = time.Second
	NormativeControlQueueCapacity = 64
	NormativeControlConcurrency   = 2
	// NormativeMPCConcurrency fixes native MPC execution to one strand and lets
	// the composition root compare total concurrency with the database pool.
	NormativeMPCConcurrency = 1
	// NormativeBackupConcurrency fixes share backup work to one strand per
	// session, for the same comparison: a hub cannot make the node spend more
	// than one strand's CPU and database connection on backups.
	NormativeBackupConcurrency = 1
)

// NormativeConfig returns a Config whose fixed fields already hold the values
// the architecture names, and whose tunable fields are zero for the caller to
// fill.
func NormativeConfig() Config {
	//nolint:exhaustruct_v5 // the tunable bounds are the caller's; the fixed ones are this package's.
	return Config{
		PairingPollInterval:  NormativePairingPollInterval,
		ControlQueueCapacity: NormativeControlQueueCapacity,
		ControlConcurrency:   NormativeControlConcurrency,
	}
}

// LivenessMargin allows scheduler, GC, and load jitter around the polling cadence.
const LivenessMargin = 30 * time.Second

// LoopLivenessWindow bounds pairing-poll progress. Connect and the entire
// handshake have their own deadlines. This watchdog does not cover individual
// session strands, and that is deliberate: a wedged control or MPC strand cannot
// be restarted away, because a restart destroys the native computations of every
// live attempt and they cannot be resumed, so a silence limit there would trade a
// detected hang for destroyed ceremonies. The Hub's heartbeat detects a dead
// session and ends it; the one track here proves the loop that reconnects.
func LoopLivenessWindow(cfg Config) time.Duration {
	return cfg.PairingPollInterval + cfg.HeartbeatTimeout + LivenessMargin
}

// Dependencies is the supervisor's constructor argument, filled by the
// composition root.
type Dependencies struct {
	Dialer       Dialer
	Pairings     PairingRepository
	Transactions TransactionManager
	Identity     SessionIdentity
	Control      ControlReactions
	MPC          MPCReactions
	Drain        SessionDrain
	Settings     SettingsRepository
	Support      SupportRepository
	// Policy fetches the Hub's signed support policy after each handshake
	// outcome. Nil means no policy is fetched; every production composition
	// wires one, and a test that is not about the policy may leave it out.
	Policy PolicySource
	// Vault is the vault plane each session publishes itself to. Nil means
	// no session attaches one; every production composition wires it, and a
	// test that is not about the vault plane may leave it out.
	Vault VaultSessions
	// Backup is the backup plane each session attaches its backup strand to.
	// Nil means no session runs one and every backup frame is dropped; every
	// production composition wires it, and a test that is not about share
	// backups may leave it out.
	Backup BackupSessions
	Config Config
	// Announcement is what every hello says about this build: the release it
	// runs (0.0.0 for a build that is not a release) and the capabilities it
	// implements, strictly ascending by byte order and unique. The
	// composition root derives both once, from the build version and the
	// chain families this build serves; the session signs them as given and
	// records them beside the Hub's answer.
	Announcement pairing.Announcement
}

// Supervisor is the process's one long-lived transport task. It owns the
// reconnect loop and the classification that decides whether a failure ended a
// session or the process; it owns no frame handling of its own.
type Supervisor struct {
	deps   Dependencies
	status *statusHolder
	clock  func() time.Time

	// loopTrack proves this loop's one unbounded operation is still
	// completing. Nil is a valid value and means "no track wired" --
	// every package test that is not itself about the watchdog passes it,
	// so a wiring test cannot forget it by omission the way a zero value
	// silently would.
	loopTrack *watchdog.Track

	// live is the session the interrupt has to reach. It is nil whenever no
	// session is established, which is what makes the interrupt safe both
	// before the first connection and after execute has returned.
	//
	// connecting is the same reach one step earlier: the cancel function of a
	// session context that exists but has no stream yet. Everything between
	// deriving that context and adopting the session -- the dial, the
	// handshake -- is a wait a stop has to be able to end.
	mu         sync.Mutex
	live       *session
	connecting context.CancelFunc
	stopping   bool
	// Preserve fatal errors from detached ceremonies so shutdown exits as failure.
	fatalErr error

	// drainOnce makes the shutdown sequence idempotent under concurrent
	// interrupts, and — this is the half worth naming — sync.Once.Do BLOCKS
	// every other caller until the first has returned. So the guard is both
	// halves at once: the sequence runs exactly once, and no interrupt
	// returns while readiness is still up or the stream is still open. A
	// second completion channel beside it would be unreachable code.
	drainOnce sync.Once

	// runner is every session's submitter for ControlReactions.Announce:
	// process-owned, constructed once here and
	// never per session, so a run it started outlives the session that
	// submitted it. withdrawFn is what reportFatal hands to drain when an
	// orphaned run's caught panic has no session left to return it to — the
	// same withdraw Task(withdraw) already closes over, captured once there
	// is one so a panic caught before the first session even connects still
	// calls a real function rather than a nil one.
	runner     *ceremonyRunner
	withdrawFn func()

	// policy runs the support policy fetch off the session path: at most one
	// at a time, at most one start per Config.HubPolicyMinInterval.
	policy *policyFetches
}

// NewSupervisor builds the supervisor.
// track is the watchdog track this supervisor proves its one unbounded
// operation against (LoopLivenessWindow). Nil is accepted and means the
// composition root chose not to wire one -- every production entrypoint
// does; a test that is not itself about the watchdog may skip it.
func NewSupervisor(deps Dependencies, track *watchdog.Track) *Supervisor {
	supervisor := &Supervisor{
		deps:       deps,
		status:     newStatusHolder(StatusUnpaired),
		clock:      time.Now,
		loopTrack:  track,
		mu:         sync.Mutex{},
		live:       nil,
		connecting: nil,
		stopping:   false,
		fatalErr:   nil,
		drainOnce:  sync.Once{},
		runner:     nil,
		withdrawFn: func() {},
		policy:     newPolicyFetches(),
	}

	supervisor.runner = newCeremonyRunner(supervisor.reportFatal)

	return supervisor
}

// Status reports the current operational state.
func (s *Supervisor) Status() Status { return s.status.get() }

// Task wraps the supervisor and withdraws readiness before session shutdown.
// Retain the callback for fatal ceremonies whose submitting session has ended.
func (s *Supervisor) Task(withdraw func()) taskgroup.Task {
	s.withdrawFn = withdraw

	return taskgroup.NewTask(s.run).Interrupt(func(error) { s.drain(withdraw) })
}

// reportFatal drains after a detached ceremony panics and preserves the exit
// error. The shared drain guard serializes this with ordinary interruption.
func (s *Supervisor) reportFatal(err error) {
	// The line names the panic's type and nothing of its value, which is whatever
	// the panicking code passed; the exit funnel reports the same description.
	logged := err
	if failure, ok := panics.As(err); ok {
		logged = panics.Describe(failure)
	}

	log.Error().Err(logged).Msg("a ceremony run panicked with no session left to report it to, ending the process")

	s.mu.Lock()
	s.fatalErr = err
	s.mu.Unlock()

	s.drain(s.withdrawFn)
}

// fatalError reads what reportFatal recorded, under the same lock it was
// written under.
func (s *Supervisor) fatalError() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.fatalErr
}

// run is the supervise loop: wait for a pairing, connect, and classify what
// came back.
func (s *Supervisor) run(ctx context.Context) error {
	// A policy fetch outlives the attempt that started it, never the loop.
	defer s.policy.stop()

	var attempts reconnects

	for !s.halted(ctx) {
		settled, err := s.connectOnce(ctx)

		// A process-terminal failure is reported however the run is ending: a
		// panic or a trust failure that arrived as the process was already
		// stopping is still the reason this process must not come back up
		// quietly.
		if endsProcess(err) {
			return err
		}

		// A session that held for a heartbeat interval says the backoff has
		// done its job. One that never connected, or ended at once, must keep
		// widening the window.
		if settled {
			attempts.succeeded()
		}

		if !s.pace(ctx, &attempts, err) {
			return s.fatalError()
		}
	}

	return s.fatalError()
}

// pace waits out the delay before the next attempt, reporting false when the
// process stopped instead.
func (s *Supervisor) pace(ctx context.Context, attempts *reconnects, err error) bool {
	// A verified refusal is an answer, not a failure to reach the Hub: the
	// backoff starts over, and the next attempt waits the refused interval
	// instead.
	if refused, ok := errors.AsType[hubRefusedError](err); ok {
		attempts.succeeded()

		return s.awaitRefusedRetry(ctx, refused)
	}

	return s.reconnect(ctx, attempts.failed(), err)
}

// reconnects counts consecutive connection attempts that did not establish a
// session. It is a type rather than a local counter so the reset and the
// increment are named where they happen.
type reconnects struct{ count int }

func (r *reconnects) succeeded() { r.count = 0 }

// failed answers which attempt the next one is, and counts it.
func (r *reconnects) failed() int {
	current := r.count
	r.count++

	return current
}

// connectOnce waits for a pairing and runs one session under it. An unpaired
// signer that is stopping answers as a session that never connected, and the
// reconnect below sees the same shutdown and stops.
func (s *Supervisor) connectOnce(ctx context.Context) (bool, error) {
	pinned, paired := s.awaitPairing(ctx)
	if !paired {
		return false, nil
	}

	return s.runSession(ctx, pinned)
}

// reconnect waits out the delay for attempt, reporting false when the process
// stopped instead.
func (s *Supervisor) reconnect(ctx context.Context, attempt int, cause error) bool {
	if s.halted(ctx) {
		return false
	}

	// A hello the Hub got wrong, or a session the Hub disowned, is not a
	// connection that dropped: a reconnect alone may not repair it, so the
	// line is an Error an operator sees.
	level := zerolog.WarnLevel
	if errors.Is(cause, errHubHelloFailed) || errors.Is(cause, errHubDisownedSession) {
		level = zerolog.ErrorLevel
	}

	log.WithLevel(level).Err(cause).Int("reconnect_attempt", attempt).Msg("hub session ended, reconnecting")

	return s.backoff(ctx, attempt)
}

// awaitPairing returns the pinned Hub, polling the singleton until one exists.
// It answers nil only when the process is stopping.
//
// The status is UNPAIRED throughout and readiness is untouched: an unpaired
// signer is a correctly configured signer waiting for its manager, not a
// broken one.
func (s *Supervisor) awaitPairing(ctx context.Context) (*pairing.HubPairing, bool) {
	for {
		pinned, found, err := s.pollPairing(ctx)
		if err == nil && found {
			return pinned, true
		}

		if err != nil {
			// A storage failure here is not an invariant violation: the row
			// may be perfectly valid and the database briefly away. It is
			// logged and re-read on the next tick, exactly like an absent
			// pairing, rather than ending the process.
			log.Warn().Err(err).Msg("reading the Hub pairing failed, retrying")
		}

		s.status.set(StatusUnpaired)

		if !sleepFor(ctx, s.deps.Config.PairingPollInterval) {
			return nil, false
		}

		if s.halted(ctx) {
			return nil, false
		}
	}
}

// pollPairing runs the one read awaitPairing repeats, wrapped in the loop
// track when one is wired: unlike the sleep beside it, which is
// already bounded by its own timer, this call carries no deadline of its
// own and would otherwise be indistinguishable, from outside this process,
// from a wedged loop.
func (s *Supervisor) pollPairing(ctx context.Context) (*pairing.HubPairing, bool, error) {
	var (
		pinned *pairing.HubPairing
		found  bool
		err    error
	)

	read := func() { pinned, found, err = s.deps.Pairings.Get(ctx) }

	if s.loopTrack != nil {
		s.loopTrack.Do(read)
	} else {
		read()
	}

	return pinned, found, err //nolint:wrapcheck // returned to this method's one caller, awaitPairing, which logs it unwrapped exactly as the inline read this replaced did.
}

// backoff waits out the reconnect delay for attempt, reporting false when the
// process stopped instead.
func (s *Supervisor) backoff(ctx context.Context, attempt int) bool {
	s.status.set(StatusBackoff)

	return sleepFor(ctx, s.backoffFor(attempt))
}

// jitterSpan is how much of each backoff step the jitter covers: the delay is
// drawn from the top half of the step's window. A full-width jitter would make
// the first reconnect after a blip indistinguishable from no backoff at all.
const jitterSpan = 2

// backoffFor is exponential between the configured bounds, with jitter inside
// each step: every reconnect delay is drawn from the half-open window below
// the step's ceiling, so a Hub coming back does not meet every signer it lost
// at the same instant.
func (s *Supervisor) backoffFor(attempt int) time.Duration {
	ceiling := s.deps.Config.BackoffInitial

	// One clamp, inside the doubling. Two -- a break on the way in and a
	// trim on the way out -- were redundant with each other, and a bound
	// nothing can move is a bound no test can hold.
	for range attempt {
		ceiling *= 2

		if ceiling >= s.deps.Config.BackoffMax {
			ceiling = s.deps.Config.BackoffMax

			break
		}
	}

	floor := ceiling / jitterSpan

	//nolint:gosec // reconnect jitter spreads reconnects in time; it guards nothing.
	return floor + time.Duration(rand.Int64N(int64(ceiling-floor)+1))
}

// halted reports whether the loop must stop: the run context ended, or the
// interrupt already began draining.
func (s *Supervisor) halted(ctx context.Context) bool {
	if ctx.Err() != nil {
		return true
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	return s.stopping
}

// adopt publishes sess as the session the interrupt must reach, and reports
// false when shutdown already began — in which case the caller must not run
// it, because the interrupt has already been and gone.
func (s *Supervisor) adopt(sess *session) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.stopping {
		return false
	}

	s.live = sess

	return true
}

func (s *Supervisor) retire() {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.live = nil
}

// holdCancel publishes the cancel function of a session context that has no
// stream yet, so a stop arriving during the dial or the handshake ends that
// wait instead of waiting it out.
func (s *Supervisor) holdCancel(cancel context.CancelFunc) {
	s.mu.Lock()
	stopping := s.stopping
	s.connecting = cancel
	s.mu.Unlock()

	// Lost the race with an interrupt that has already read connecting:
	// cancel here, or this dial runs to its own bound with nobody to stop it.
	if stopping {
		cancel()
	}
}

func (s *Supervisor) releaseCancel() {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.connecting = nil
}

// drain withdraws readiness, closes the stream, withdraws admission, and stops
// native work. The entrypoint closes custody only after the task group exits.
//
// Close before taking the send lease: a peer's flow control can otherwise hold
// that lease indefinitely and prevent withdrawal. The closed stream blocks new
// input while withdrawal waits for in-flight sends.
// Concurrent callers wait for the same drain sequence to finish.
func (s *Supervisor) drain(withdraw func()) {
	s.drainOnce.Do(func() { s.drainSequence(withdraw) })
}

func (s *Supervisor) drainSequence(withdraw func()) {
	withdraw()

	s.status.set(StatusDraining)

	s.mu.Lock()
	s.stopping = true
	live := s.live
	connecting := s.connecting
	s.mu.Unlock()

	if connecting != nil {
		connecting()
	}

	if live != nil {
		// Cancel and close FIRST, so a flow-controlled send returns and gives
		// up the lease the withdrawal below has to take.
		live.cancel()
		s.closeStream(live)

		s.withdrawAdmission(live)
	}

	s.runDrainHooks()
}

// withdrawAdmission runs the leased withdrawal under the same bound every
// other shutdown step gets, and records when it could not be fenced.
//
// The budget is the step's, not the session's: a send that has not returned
// since the stream was cancelled and closed is not going to, and a shutdown
// that waited on it forever would be the deadlock the ordering above exists to
// avoid. The session logs why it fell back; this line is what places that in
// the sequence, so a degraded shutdown is visible from the supervisor's own
// account of it.
func (s *Supervisor) withdrawAdmission(live *session) {
	ctx, cancel := context.WithTimeout(context.Background(), s.deps.Config.DrainTimeout)
	defer cancel()

	if !live.refuseAdmission(ctx) {
		log.Warn().Dur("timeout", s.deps.Config.DrainTimeout).
			Msg("admission was withdrawn without the send lease; one in-flight frame may still reach the Hub")
	}
}

// closeStream closes the live stream under the same bound every other
// shutdown step gets. Close is what unblocks the reader, so a Close that
// itself hangs would hold the whole sequence -- and with it process exit --
// open behind a peer this process is trying to stop talking to.
func (s *Supervisor) closeStream(live *session) {
	closed := make(chan error, 1)

	go func() { closed <- live.stream.Close() }()

	timer := time.NewTimer(s.deps.Config.DrainTimeout)
	defer timer.Stop()

	select {
	case closeErr := <-closed:
		if closeErr != nil {
			log.Warn().Err(closeErr).Msg("closing the Hub stream failed during shutdown")
		}
	case <-timer.C:
		log.Warn().Dur("timeout", s.deps.Config.DrainTimeout).
			Msg("closing the Hub stream timed out, abandoning it")
	}
}

// drainStep names one bounded shutdown step for runDrainStep.
type drainStep struct {
	name string
	run  func(context.Context) error
}

// runDrainHooks performs the worker-owned half of the shutdown, each step
// under its own fixed bound so a wedged one cannot hold process exit open,
// plus one transport-owned step of the same shape.
//
// The context is deliberately detached from the run context: by the time an
// interrupt runs, that context is already cancelled, and bounded database work
// under an already-cancelled context is no work at all.
func (s *Supervisor) runDrainHooks() {
	var steps []drainStep

	if s.deps.Drain != nil {
		steps = append(steps, drainStep{"aborting native MPC attempts", s.deps.Drain.AbortNativeAttempts})
	}

	// Runs whether or not a worker Drain is wired: this step is this
	// package's own, not the worker layer's (runner.go). Placed after
	// AbortNativeAttempts and before QuarantinePendingMaterial on purpose —
	// AbortNativeAttempts is what cancels a ceremony run's OWN context
	// (Relay.Open's runCtx, workers/relay.go), which is what unblocks a call
	// the runner is executing for a session that may be long gone, and this
	// step waits, bounded like every other, for that unblocked goroutine to
	// actually finish unwinding — write its failure row, zero its share — so
	// QuarantinePendingMaterial, next, sees those writes instead of racing
	// them.
	steps = append(steps, drainStep{"awaiting ceremony runs the process still owns", s.runner.awaitIdle})

	if s.deps.Drain != nil {
		steps = append(steps, drainStep{"quarantining pending material", s.deps.Drain.QuarantinePendingMaterial})
	}

	for _, step := range steps {
		s.runDrainStep(step.name, step.run)
	}
}

// runDrainStep runs one worker-owned step under a fixed bound and ABANDONS it
// if the bound expires.
//
// Handing the step a context with a deadline is not by itself a bound: an
// implementation that never reads it would hold process exit open for as long
// as it liked. Waiting on the step from outside is what makes the ceiling
// real; the abandoned goroutine dies with the process, which is already on its
// way out by the time this can happen.
func (s *Supervisor) runDrainStep(name string, run func(context.Context) error) {
	ctx, cancel := context.WithTimeout(context.Background(), s.deps.Config.DrainTimeout)
	defer cancel()

	finished := make(chan error, 1)

	go func() { finished <- run(ctx) }()

	select {
	case err := <-finished:
		if err != nil {
			log.Error().Err(err).Str("step", name).Msg("bounded shutdown step failed")
		}
	case <-ctx.Done():
		log.Error().Str("step", name).Dur("timeout", s.deps.Config.DrainTimeout).
			Msg("bounded shutdown step did not return inside its budget, abandoning it")
	}
}

// sleepFor waits for d, reporting false when ctx ended first.
func sleepFor(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()

	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// errStreamClosed is what an ordinary end of the stream reads as. It is an
// ordinary session failure by construction: nothing wraps it as terminal.
var errStreamClosed = errors.New("the Hub closed the stream")
