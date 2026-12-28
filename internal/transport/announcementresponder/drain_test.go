//nolint:testpackage // exercises the unexported session drain and write pump (drain, adopt, deliverUnderLease, startWritePump) over a gated stream.
package announcementresponder

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/ids"
	"github.com/vilna-io/vks-signer/internal/domain/pairing"
)

// The two steps between withdrawing readiness and closing the stream —
// refusing admission and cancelling the session — leave no trace outside this
// package, and they are exactly the two a reordering would silently drop. This
// test drives the sequence directly so all six steps are placed against each
// other.
func TestTheShutdownSequenceRunsEveryStepInOrder(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		steps := &orderRecorder{mu: sync.Mutex{}, seen: nil}
		supervisor, live := supervisorWithLiveSession(t, steps, time.Second)

		require.True(t, supervisor.adopt(live))

		supervisor.drain(func() { steps.record("withdraw-readiness") })

		require.Equal(t, []string{
			"withdraw-readiness",
			"cancel-session",
			"close-stream",
			"refuse-admission",
			"abort-native-mpc",
			"quarantine-material",
		}, steps.recorded())

		require.False(t, live.admits(), "admission was never refused")
	})
}

// Interrupt functions may run concurrently — the task group says so — and a
// second one must neither repeat the sequence nor return while the first is
// still in the middle of it. A caller that saw drain return is entitled to
// believe readiness is down and the stream is closed.
func TestConcurrentInterruptsDrainExactlyOnce(t *testing.T) {
	t.Parallel()

	const callers = 8

	steps := &orderRecorder{mu: sync.Mutex{}, seen: nil}
	supervisor, live := supervisorWithLiveSession(t, steps, time.Second)

	require.True(t, supervisor.adopt(live))

	var withdrawals atomic.Int64

	start := make(chan struct{})
	// Each caller reports what the sequence had done BY THE TIME ITS OWN
	// drain returned. That is the half a "ran once" count cannot show: a
	// caller returning early would snapshot a sequence still in progress,
	// and its process would carry on believing readiness was already down.
	seen := make(chan []string, callers)

	// Wide enough that a caller racing past the guard would be seen returning
	// while the withdrawal is still running.
	const pause = 100 * time.Millisecond

	// Outside a bubble: every caller after the first waits inside drain's
	// sync.Once, on a mutex, and a bubble whose goroutine waits on a mutex
	// never counts as blocked, so its clock could not move past the pause.
	// The wait on seen is real for that reason, and its guard is the
	// sequence's own ceiling: the pause, then five steps each bounded by
	// DrainTimeout (the stream close, the admission withdrawal and the three
	// hooks).
	guard := time.After(pause + 5*live.config.DrainTimeout)

	for range callers {
		go func() {
			<-start

			supervisor.drain(func() {
				time.Sleep(pause)
				withdrawals.Add(1)
				steps.record("withdraw-readiness")
			})

			seen <- steps.recorded()
		}()
	}

	close(start)

	complete := []string{
		"withdraw-readiness",
		"cancel-session",
		"close-stream",
		"refuse-admission",
		"abort-native-mpc",
		"quarantine-material",
	}

	for range callers {
		select {
		case snapshot := <-seen:
			require.Equal(t, complete, snapshot,
				"an interrupt returned before the sequence it shares had finished")
		case <-guard:
			t.Fatal("a concurrent interrupt did not return within the drain sequence's ceiling")
		}
	}

	require.Equal(t, int64(1), withdrawals.Load(), "the shutdown sequence ran more than once")
	require.Equal(t, complete, steps.recorded())
}

// A worker step that never reads its context is not bounded by being handed
// one. The wait has to be from the outside, and the step abandoned when the
// budget expires — otherwise a wedged quarantine holds process exit open for
// as long as it likes.
func TestANonCooperativeShutdownStepIsAbandoned(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		const budget = 200 * time.Millisecond

		steps := &orderRecorder{mu: sync.Mutex{}, seen: nil}
		supervisor, live := supervisorWithLiveSession(t, steps, budget)

		// A hook that ignores cancellation entirely, released only at the end
		// of the test so nothing is left running in the bubble.
		release := make(chan struct{})
		defer close(release)

		supervisor.deps.Drain = &stubbornDrain{into: steps, release: release}

		require.True(t, supervisor.adopt(live))

		started := time.Now()
		supervisor.drain(func() { steps.record("withdraw-readiness") })

		// The bubble's clock moves only while every goroutine waits, so the
		// elapsed time is the sum of the timers the sequence ran out: the
		// stream close, the admission withdrawal, the ceremony runs and the
		// quarantine each return at once, and the hung abort costs exactly
		// one DrainTimeout. A sequence that waited on the hung step would
		// never return; one under a longer bound would spend more, and one
		// that skipped a step would not reach the quarantine.
		require.Equal(t, live.config.DrainTimeout, time.Since(started),
			"the hung step was not abandoned exactly when its budget ran out")
		require.Contains(t, steps.recorded(), "quarantine-material",
			"the sequence stopped at the step that hung instead of abandoning it")
	})
}

// The same bound covers the stream close, which is what unblocks the reader: a
// Close that hangs would hold the whole sequence open behind a peer this
// process is trying to stop talking to.
func TestAStreamCloseThatHangsIsAbandoned(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		const budget = 200 * time.Millisecond

		steps := &orderRecorder{mu: sync.Mutex{}, seen: nil}
		supervisor, live := supervisorWithLiveSession(t, steps, budget)

		release := make(chan struct{})
		defer close(release)

		live.stream = &hangingStream{release: release}

		require.True(t, supervisor.adopt(live))

		started := time.Now()
		supervisor.drain(func() { steps.record("withdraw-readiness") })

		// The hung close costs exactly one DrainTimeout; the admission
		// withdrawal and the three drain hooks after it return at once.
		require.Equal(t, live.config.DrainTimeout, time.Since(started),
			"the hanging stream close was not abandoned exactly when its budget ran out")
		require.Contains(t, steps.recorded(), "quarantine-material",
			"the sequence stopped at the close instead of abandoning it")
	})
}

// ── the fixture ──────────────────────────────────────────────────────────

type orderRecorder struct {
	mu   sync.Mutex
	seen []string
}

func (r *orderRecorder) record(step string) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.seen = append(r.seen, step)
}

func (r *orderRecorder) recorded() []string {
	r.mu.Lock()
	defer r.mu.Unlock()

	return append([]string(nil), r.seen...)
}

// recordingStream notes the moment it closes, which is the one shutdown step
// visible from outside this package.
type recordingStream struct{ into *orderRecorder }

func (recordingStream) Send(pairing.SignerFrame) error { return nil }

func (recordingStream) Recv() (pairing.HubFrame, error) { return pairing.HubFrame{}, nil }

func (recordingStream) ResolveSigners(context.Context, []ids.SignerID) ([]pairing.SignerBundle, error) {
	return nil, nil
}

func (s recordingStream) Close() error {
	s.into.record("close-stream")

	return nil
}

// hangingStream never finishes closing.
type hangingStream struct{ release chan struct{} }

func (hangingStream) Send(pairing.SignerFrame) error { return nil }

func (hangingStream) Recv() (pairing.HubFrame, error) { return pairing.HubFrame{}, nil }

func (hangingStream) ResolveSigners(context.Context, []ids.SignerID) ([]pairing.SignerBundle, error) {
	return nil, nil
}

func (s hangingStream) Close() error {
	<-s.release

	return nil
}

// recordingDrain is the worker-owned half of the shutdown, and it is also
// where "refuse-admission" gets PLACED.
//
// Withdrawing admission leaves no trace of its own — it lowers a generation —
// and it now happens after the stream is closed and before these hooks run.
// So the first hook attests it: the entry appears only if the
// admission is already down by the time this runs, which means a sequence that
// withdrew late would be missing it rather than merely having it out of order.
type recordingDrain struct {
	into      *orderRecorder
	withdrawn func() bool
}

func (d recordingDrain) AbortNativeAttempts(context.Context) error {
	if d.withdrawn != nil && d.withdrawn() {
		d.into.record("refuse-admission")
	}

	d.into.record("abort-native-mpc")

	return nil
}

func (d recordingDrain) QuarantinePendingMaterial(context.Context) error {
	d.into.record("quarantine-material")

	return nil
}

// stubbornDrain ignores cancellation entirely, which is the only shape that
// tells a real bound from a deadline nobody reads.
type stubbornDrain struct {
	into    *orderRecorder
	release chan struct{}
}

func (d *stubbornDrain) AbortNativeAttempts(context.Context) error {
	d.into.record("abort-native-mpc")
	<-d.release

	return nil
}

func (d *stubbornDrain) QuarantinePendingMaterial(context.Context) error {
	d.into.record("quarantine-material")

	return nil
}

func supervisorWithLiveSession(t *testing.T, steps *orderRecorder, budget time.Duration) (*Supervisor, *session) {
	t.Helper()

	config := NormativeConfig()
	config.DrainTimeout = budget
	config.MPCQueueCapacity = 1

	live := &session{
		stream:           recordingStream{into: steps},
		config:           config,
		control:          newControlQueue(config.ControlQueueCapacity),
		mpc:              newMPCQueue(config.MPCQueueCapacity),
		outbound:         make(chan outbound, 1),
		signerID:         ids.SignerID(uuid.New()),
		controlReactions: nil,
		mpcReactions:     nil,
		generation:       1,
		lastInbound:      atomic.Int64{},
		admission:        atomic.Uint64{},
		sendLease:        make(chan struct{}, 1),
		clock:            time.Now,
	}

	supervisor := NewSupervisor(Dependencies{
		Drain:  recordingDrain{into: steps, withdrawn: func() bool { return !live.admits() }},
		Config: config,
	}, nil)

	live.admission.Store(sessionOpen)

	// Cancellation must precede admission withdrawal and release blocked sends.
	live.cancel = func() {
		if !live.admits() {
			steps.record("refuse-admission-too-early")
		}

		steps.record("cancel-session")
	}

	return supervisor, live
}

// Close the stream before acquiring the send lease for withdrawal. Otherwise a
// peer that stops reading could prevent shutdown from acquiring that lease.
// The drain budget is 30 s, so a shutdown in the wrong order is still waiting
// for the lease when the bubble settles without its clock having moved.
func TestTheShutdownClosesTheStreamBeforeItWaitsForTheSendLease(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		const budget = 30 * time.Second

		steps := &orderRecorder{mu: sync.Mutex{}, seen: nil}
		supervisor, live := supervisorWithLiveSession(t, steps, budget)

		stream := newGatedStream()
		live.stream = stream

		pump := startWritePump(stream, live.deliverUnderLease)
		defer pump.stop()

		receipt := pairing.SignerFrame{
			Kind:          pairing.SignerFrameRelayAccepted,
			RelayAccepted: &pairing.RelayReceipt{MessageID: ids.MessageID{}, AttemptID: ids.AttemptID{}},
		}

		// A send stuck in the peer's flow control, holding the lease.
		pump.offer(outbound{frame: receipt, admission: sessionOpen})
		<-stream.entered

		require.True(t, supervisor.adopt(live))

		finished := make(chan struct{})

		go func() {
			defer close(finished)

			supervisor.drain(func() { steps.record("withdraw-readiness") })
		}()

		// Once the bubble settles without its clock moving, a shutdown that
		// waited for the lease is still inside its 30 s budget.
		synctest.Wait()

		select {
		case <-finished:
		default:
			t.Fatal("the shutdown waited for a send its own order should have released")
		}

		require.False(t, live.admits(), "admission survived the shutdown")

		select {
		case err := <-pump.results:
			require.NoError(t, err)
		default:
			t.Fatal("the send the close released never finished")
		}
	})
}
