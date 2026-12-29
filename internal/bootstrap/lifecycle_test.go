//nolint:testpackage // reportShutdown is the decision core behind os.Exit.
package bootstrap

import (
	"context"
	"errors"
	"os"
	"os/signal"
	"syscall"
	"testing"
	"time"

	"github.com/getsentry/sentry-go"
	"github.com/gokern/panics"
	"github.com/gokern/taskgroup"
	"github.com/stretchr/testify/require"

	"github.com/vilna-io/vks-signer/internal/testutil/pgtest"
	"github.com/vilna-io/vks-signer/internal/testutil/testinfra"
)

// postgresServer is this package's PostgreSQL server, which TestMain starts
// before the tests and stops after them.
//
//nolint:gochecknoglobals // one server per test binary is the unit of isolation; every test clones from it.
var postgresServer = pgtest.Postgres("../../database/postgres/migrations")

func TestMain(m *testing.M) {
	testinfra.Main(m, testinfra.Teardown(closeReporter), testinfra.Start(postgresServer))
}

// RecoverInto is deferred first in every Run, so its contract is what the exit
// funnel classifies: a clean run leaves the named return alone, and a panic
// becomes an error that panics.Is finds.
func TestRecoverInto(t *testing.T) {
	t.Parallel()

	//nolint:nonamedreturns // RecoverInto writes the named return, which is the contract under test
	run := func(body func()) (err error) {
		defer RecoverInto(&err)

		body()

		return err
	}

	t.Run("a clean run writes nothing", func(t *testing.T) {
		t.Parallel()

		require.NoError(t, run(func() {}))
	})

	t.Run("a panic becomes a panic-classified error", func(t *testing.T) {
		t.Parallel()

		err := run(func() { panic("boom") })

		require.Error(t, err)
		require.True(t, panics.Is(err))
	})

	t.Run("a clean run keeps the error a cleanup already wrote", func(t *testing.T) {
		t.Parallel()

		prior := errors.New("cleanup failed")

		err := prior
		func() {
			defer RecoverInto(&err)
		}()

		require.Equal(t, prior, err)
	})

	t.Run("a lone panic is the result itself, not a join", func(t *testing.T) {
		t.Parallel()

		err := run(func() { panic("boom") })

		require.Equal(t, 1, joinedLeaves(err))
	})

	t.Run("a panic after a cleanup error joins instead of overwriting", func(t *testing.T) {
		t.Parallel()

		prior := errors.New("cleanup failed")

		err := prior
		func() {
			defer RecoverInto(&err)

			panic("boom")
		}()

		require.ErrorIs(t, err, prior, "the error a cleanup defer joined must survive")
		require.True(t, panics.Is(err))
	})

	t.Run("the recovered panic fails the exit funnel", func(t *testing.T) {
		t.Parallel()

		require.True(t, reportShutdown(run(func() { panic("boom") })))
	})
}

// joinedLeaves counts the errors errors.Join put together, or 1 for any other
// error.
func joinedLeaves(err error) int {
	joined, ok := err.(interface{ Unwrap() []error })
	if !ok {
		return 1
	}

	return len(joined.Unwrap())
}

//nolint:paralleltest // mutates process-global signal and reporter state.
func TestReportShutdown(t *testing.T) {
	//nolint:paralleltest // reportShutdown flushes the process-global reporter.
	t.Run("a clean finish is not a failure", func(t *testing.T) {
		require.False(t, reportShutdown(nil))
	})

	//nolint:paralleltest // reportShutdown reports through process-global state.
	t.Run("a real error demands a non-zero exit", func(t *testing.T) {
		require.True(t, reportShutdown(errors.New("listener exploded")))
	})

	//nolint:paralleltest // delivers a signal to the whole test process.
	t.Run("an operator signal is not a failure", func(t *testing.T) {
		require.False(t, reportShutdown(runUntilSignal(t, func(ctx context.Context) error {
			<-ctx.Done()

			return nil
		})))
	})

	//nolint:paralleltest // delivers a signal to the whole test process.
	t.Run("a panic during shutdown outranks the signal", func(t *testing.T) {
		err := runUntilSignal(t, func(ctx context.Context) error {
			<-ctx.Done()

			panic("boom during shutdown")
		})

		require.True(t, panics.Is(err))
		require.True(t, reportShutdown(err))
	})

	//nolint:paralleltest // delivers a signal to the whole test process.
	t.Run("a cleanup failure during shutdown outranks the signal", func(t *testing.T) {
		err := runUntilSignal(t, func(ctx context.Context) error {
			<-ctx.Done()

			return nil
		}, func(error) error { return errors.New("cleanup failed") })

		require.False(t, panics.Is(err))
		require.True(t, reportShutdown(err))
	})
}

func runUntilSignal(t *testing.T, task taskgroup.ExecuteFunc, defers ...taskgroup.DeferFunc) error {
	t.Helper()

	armed := make(chan os.Signal, 1)
	signal.Notify(armed, syscall.SIGTERM)
	t.Cleanup(func() { signal.Stop(armed) })

	tasks := taskgroup.New()
	tasks.Add(taskgroup.SignalTask(syscall.SIGTERM))
	tasks.AddFunc(task)

	for _, fn := range defers {
		tasks.Defer(fn)
	}

	stopped := make(chan error, 1)
	go func() { stopped <- RunTasks(t.Context(), tasks) }()

	for {
		require.NoError(t, syscall.Kill(syscall.Getpid(), syscall.SIGTERM))

		select {
		case err := <-stopped:

			return err
		case <-time.After(signalRetry):
		}
	}
}

const signalRetry = 20 * time.Millisecond

// closeReporter closes the stock error-reporting worker after the tests and
// before leak inspection.
func closeReporter() error {
	if client := sentry.CurrentHub().Client(); client != nil {
		client.Close()
	}

	return nil
}
