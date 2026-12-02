package announcement_responder_test

import (
	"context"
	"testing"
	"time"

	"github.com/gokern/taskgroup"
	"github.com/gokern/watchdog"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/domain/pairing"
	"github.com/vilna-io/vks-signer/internal/transport/announcement_responder"
)

// wedgedPairings never returns from Get on its own — it is the test seam
// that stops the supervisor's process-lifetime loop from ticking, standing
// in for a Postgres read that hangs. It does honor ctx.Done(), which is what
// lets this test end the wedge deterministically instead of leaking the
// goroutine past the package's own goleak barrier (main_test.go) — the
// production code under test has no such out; only this stub does.
type wedgedPairings struct{}

func (wedgedPairings) Get(ctx context.Context) (*pairing.HubPairing, error) {
	<-ctx.Done()

	return nil, ctx.Err() //nolint:wrapcheck // a stub answering the interface it implements, not a real adapter.
}

func (wedgedPairings) AdvanceSessionGeneration(context.Context, time.Time) (*pairing.HubPairing, error) {
	panic("not reached: this test's wedged read never lets the loop get this far")
}

// A blocked pairing-poll read must make the supervisor fail its liveness check.
func TestAWedgedProcessLifetimeLoopFlipsLiveness(t *testing.T) {
	t.Parallel()

	config := announcement_responder.Config{
		PairingPollInterval: time.Hour, // never reached: Get blocks before any sleep runs
		HeartbeatTimeout:    time.Hour,
	}

	const testWindow = 100 * time.Millisecond

	dog := watchdog.New()
	track := dog.Track("supervisor_loop", watchdog.NoStuckUnit(testWindow))
	dog.Arm()

	require.True(t, dog.Live(), "the watchdog must start live once armed")

	supervisor := announcement_responder.NewSupervisor(announcement_responder.Dependencies{
		Pairings: wedgedPairings{},
		Config:   config,
	}, track)

	tasks := taskgroup.New()
	tasks.Add(supervisor.Task(func() {}))

	runContext, cancel := context.WithCancel(t.Context())

	done := make(chan error, 1)

	go func() { done <- tasks.Run(runContext) }()

	require.Eventually(t, func() bool { return !dog.Live() }, 2*time.Second, 10*time.Millisecond,
		"a wedged loop must flip liveness false within its own window")

	// Unblocks wedgedPairings.Get and lets the supervisor's own shutdown
	// sequence run, so this goroutine does not outlive the test.
	cancel()

	select {
	case shutdownErr := <-done:
		t.Logf("Supervisor joined after cancellation: %v", shutdownErr)
	case <-time.After(5 * time.Second):
		t.Fatal("the supervisor never returned after cancellation")
	}
}
