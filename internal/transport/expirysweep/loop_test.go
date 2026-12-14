package expirysweep_test

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gokern/taskgroup"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/transport/expirysweep"
	workersexpirysweep "github.com/vilna-io/vks-signer/internal/workers/expirysweep"
)

type scripted struct {
	calls atomic.Int32
	fail  error
}

func (s *scripted) Sweep(context.Context) (workersexpirysweep.Result, error) {
	// The first pass fails; every later one succeeds.
	first := s.calls.Add(1) == 1
	if first && s.fail != nil {
		return workersexpirysweep.Result{}, s.fail
	}

	return workersexpirysweep.Result{}, nil
}

func run(t *testing.T, sweeper expirysweep.Sweeper) (context.CancelFunc, <-chan error) {
	t.Helper()

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)

	group := taskgroup.New()
	group.Add(expirysweep.NewLoop(sweeper, 5*time.Millisecond).Task())

	go func() { done <- group.Run(ctx) }()

	return cancel, done
}

// The loop sweeps at start and again on every interval, so work that comes due
// while the process runs is retired without a restart.
func TestTheLoopSweepsRepeatedly(t *testing.T) {
	t.Parallel()

	sweeper := &scripted{}
	cancel, done := run(t, sweeper)

	require.Eventually(t, func() bool { return sweeper.calls.Load() >= 3 },
		5*time.Second, time.Millisecond, "the loop did not sweep again")

	cancel()
	require.NoError(t, <-done, "a stop is the loop's ordinary end")
}

// A failed pass is reported and the loop goes on: a database that is briefly
// away must not end the task group, which stops at the first task to return.
func TestAFailedPassDoesNotEndTheLoop(t *testing.T) {
	t.Parallel()

	sweeper := &scripted{fail: errors.New("the database is away")}
	cancel, done := run(t, sweeper)

	require.Eventually(t, func() bool { return sweeper.calls.Load() >= 3 },
		5*time.Second, time.Millisecond, "the loop stopped after a failed pass")

	select {
	case err := <-done:
		t.Fatalf("the loop returned after a failed pass: %v", err)
	default:
	}

	cancel()
	require.NoError(t, <-done)
}
