package announcementresponder_test

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/transport/announcementresponder"
)

// Withdraw readiness before teardown and close the stream before aborting
// native work. Otherwise new work could enter a draining process or frames
// could reach an attempt already being aborted.
func TestShutdownRunsItsStepsInTheFixedOrder(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.pairings.appear()
		self.expectMaybeSessions(t)

		self.start(t)

		stream := dialer.stream(t, 0)
		stream.onClose(func() { self.steps.record("close-stream") })
		self.handshake(t, stream)
		self.awaitStatus(t, announcementresponder.StatusConnected)

		require.NoError(t, self.stop(t))

		require.Equal(t,
			[]string{"withdraw-readiness", "close-stream", "abort-native-mpc", "quarantine-material"},
			self.steps.recorded())

		require.True(t, stream.isClosed())
		require.Equal(t, announcementresponder.StatusDraining, self.supervisor.Status())
	})
}

// Readiness is withdrawn once and only for shutdown. A signer that flapped it
// on every reconnect would be restarted by its orchestrator for doing exactly
// what it is supposed to do.
func TestReadinessIsWithdrawnOnceAndOnlyForShutdown(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := newFakeDialer(refusingDial(), refusingDial(), openingDial())
		self := newHarness(t, dialer, nil)
		self.pairings.appear()
		// The stop lands as soon as the third dial opens: whether the
		// session's relay strand reached its attach before the interrupt is
		// the race this test itself is driving, so the attach is armed, not
		// pinned.
		self.expectMaybeSessions(t)

		self.start(t)

		// The two refused dials wait out the first two backoff steps, at
		// most BackoffInitial and then the doubled step, which BackoffMax
		// caps.
		time.Sleep(self.config.BackoffInitial + self.config.BackoffMax)
		synctest.Wait()
		require.Equal(t, 3, dialer.callCount(), "the supervisor never got past its failed dials")

		require.Zero(t, self.withdrawn.Load(), "readiness was withdrawn during reconnect")

		require.NoError(t, self.stop(t))
		require.Equal(t, int64(1), self.withdrawn.Load())
	})
}

// The interrupt has to be safe both before a session exists and after one has
// gone. A supervisor stopped while UNPAIRED has nothing to close, and the
// worker-owned steps still run: a previous process may have left material
// behind, and this is where a clean stop says so.
func TestShutdownIsSafeWithNoSessionAtAll(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		self := newHarness(t, alwaysOpens(), nil)

		self.start(t)
		self.awaitStatus(t, announcementresponder.StatusUnpaired)

		require.NoError(t, self.stop(t))

		require.Equal(t,
			[]string{"withdraw-readiness", "abort-native-mpc", "quarantine-material"},
			self.steps.recorded())
	})
}

// Every shutdown step is bounded. A worker step that hangs must not hold
// process exit open: the sequence spends its budget and moves on.
func TestShutdownIsBoundedWhenAWorkerStepHangs(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		self := newHarness(t, alwaysOpens(), func(c *announcementresponder.Config) {
			c.DrainTimeout = 200 * time.Millisecond
		})
		self.drain.stall = true

		self.start(t)
		self.awaitStatus(t, announcementresponder.StatusUnpaired)

		elapsed, err := self.stopTimed()
		require.NoError(t, err)

		// With no session there is no stream to close and no admission to
		// withdraw: the sequence is the three drain hooks, of which only the
		// stalled abort runs its DrainTimeout out. The stall honours its
		// context, so this pins that the step is handed a context bounded by
		// exactly DrainTimeout: a step handed none would never return. That a
		// step ignoring its context is abandoned is the drain test's claim.
		require.Equal(t, self.config.DrainTimeout, elapsed,
			"the hanging shutdown step was not abandoned exactly when its budget ran out")
		require.Contains(t, self.steps.recorded(), "quarantine-material",
			"the sequence stopped at the step that hung instead of finishing")
	})
}

// A cancelled run is a clean stop, not a failure: the exit funnel classifies a
// signal-only result as clean, and a supervisor that reported its own
// cancellation would turn every ordinary stop into a non-zero exit.
func TestCancellationIsACleanStop(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialer := alwaysOpens()
		self := newHarness(t, dialer, nil)
		self.pairings.appear()
		self.expectMaybeSessions(t)

		self.start(t)
		self.handshake(t, dialer.stream(t, 0))
		self.awaitStatus(t, announcementresponder.StatusConnected)

		require.NoError(t, self.stop(t))
	})
}

// A stop that arrives while the channel is still connecting must end that
// wait, not wait it out. The dial has a bound of its own — ten seconds in a
// deployment — and a process that spent it on every stop would look wedged to
// whatever is trying to restart it.
func TestAStopDuringTheDialIsPrompt(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		dialing := make(chan struct{})

		dialer := newFakeDialer(func() (announcementresponder.Stream, error) {
			close(dialing)

			return nil, errDialRefused
		})

		// The dial's own bound, as the adapter has one: a stop that did not
		// reach into the dial would wait exactly this long.
		const dialBound = time.Hour

		self := newHarness(t, dialer, nil)
		self.pairings.appear()
		self.blockDial(t, dialBound)

		self.start(t)

		takeSettled(t, dialing, "the supervisor never began dialling")

		elapsed, err := self.stopTimed()
		require.NoError(t, err)

		// Nothing the stop waits on here has a timer of its own: the drain
		// hooks of this harness return at once, so a stop that cancels the
		// dial takes no time at all, and one that does not takes dialBound.
		require.Zero(t, elapsed, "the stop waited out the dial instead of cancelling it")
	})
}
