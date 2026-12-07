package announcementresponder_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/transport/announcementresponder"
)

// Withdraw readiness before teardown and close the stream before aborting
// native work. Otherwise new work could enter a draining process or frames
// could reach an attempt already being aborted.
func TestShutdownRunsItsStepsInTheFixedOrder(t *testing.T) {
	t.Parallel()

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
}

// Readiness is withdrawn once and only for shutdown. A signer that flapped it
// on every reconnect would be restarted by its orchestrator for doing exactly
// what it is supposed to do.
func TestReadinessIsWithdrawnOnceAndOnlyForShutdown(t *testing.T) {
	t.Parallel()

	dialer := newFakeDialer(refusingDial(), refusingDial(), openingDial())
	self := newHarness(t, dialer, nil)
	self.pairings.appear()
	// The stop lands as soon as the third dial opens: whether the session's
	// relay strand reached its attach before the interrupt is the race this
	// test itself is driving, so the attach is armed, not pinned.
	self.expectMaybeSessions(t)

	self.start(t)

	require.Eventually(t, func() bool { return dialer.callCount() >= 3 },
		patience, tick/2, "the supervisor never got past its failed dials")

	require.Zero(t, self.withdrawn.Load(), "readiness was withdrawn during reconnect")

	require.NoError(t, self.stop(t))
	require.Equal(t, int64(1), self.withdrawn.Load())
}

// The interrupt has to be safe both before a session exists and after one has
// gone. A supervisor stopped while UNPAIRED has nothing to close, and the
// worker-owned steps still run: a previous process may have left material
// behind, and this is where a clean stop says so.
func TestShutdownIsSafeWithNoSessionAtAll(t *testing.T) {
	t.Parallel()

	self := newHarness(t, alwaysOpens(), nil)

	self.start(t)
	self.awaitStatus(t, announcementresponder.StatusUnpaired)

	require.NoError(t, self.stop(t))

	require.Equal(t,
		[]string{"withdraw-readiness", "abort-native-mpc", "quarantine-material"},
		self.steps.recorded())
}

// Every shutdown step is bounded. A worker step that hangs must not hold
// process exit open: the sequence spends its budget and moves on.
func TestShutdownIsBoundedWhenAWorkerStepHangs(t *testing.T) {
	t.Parallel()

	const bound = 200 * time.Millisecond

	self := newHarness(t, alwaysOpens(), func(c *announcementresponder.Config) { c.DrainTimeout = bound })
	self.drain.stall = true

	self.start(t)
	self.awaitStatus(t, announcementresponder.StatusUnpaired)

	started := time.Now()
	require.NoError(t, self.stop(t))
	elapsed := time.Since(started)

	require.Less(t, elapsed, 4*bound, "a hanging shutdown step was waited on without a bound")
	require.Contains(t, self.steps.recorded(), "quarantine-material",
		"the sequence stopped at the step that hung instead of finishing")
}

// A cancelled run is a clean stop, not a failure: the exit funnel classifies a
// signal-only result as clean, and a supervisor that reported its own
// cancellation would turn every ordinary stop into a non-zero exit.
func TestCancellationIsACleanStop(t *testing.T) {
	t.Parallel()

	dialer := alwaysOpens()
	self := newHarness(t, dialer, nil)
	self.pairings.appear()
	self.expectMaybeSessions(t)

	self.start(t)
	self.handshake(t, dialer.stream(t, 0))
	self.awaitStatus(t, announcementresponder.StatusConnected)

	require.NoError(t, self.stop(t))
}

// A stop that arrives while the channel is still connecting must end that
// wait, not wait it out. The dial has a bound of its own — ten seconds in a
// deployment — and a process that spent it on every stop would look wedged to
// whatever is trying to restart it.
func TestAStopDuringTheDialIsPrompt(t *testing.T) {
	t.Parallel()

	dialing := make(chan struct{})

	dialer := newFakeDialer(func() (announcementresponder.Stream, error) {
		close(dialing)

		return nil, errDialRefused
	})

	self := newHarness(t, dialer, func(c *announcementresponder.Config) {
		// A dial bound far beyond any patience this test has: only the
		// shutdown reaching into the dial can end it inside the window below.
		c.HandshakeTimeout = time.Hour
	})
	self.pairings.appear()
	self.blockDial(t, dialing)

	self.start(t)

	select {
	case <-dialing:
	case <-time.After(patience):
		t.Fatal("the supervisor never began dialling")
	}

	started := time.Now()
	require.NoError(t, self.stop(t))

	require.Less(t, time.Since(started), patience/2,
		"the stop waited out the dial instead of cancelling it")
}
